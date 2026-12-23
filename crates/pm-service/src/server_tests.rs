use super::*;
use crate::file::init_test_data_dir;
use crate::protocol::{
    OperationState, SECURE_HELLO_LEN, decode_responses, decrypt_record_stream, verify_server_hello,
};
use crate::vault::{Vault, VaultCredentials, VaultEntry};

// Extract typed records with a useful failure message, without repeating the
// same match in every protocol test. Borrowed expressions stay borrowed.
macro_rules! payload {
    ($payload:expr, $variant:ident) => {
        match $payload {
            ResponsePayload::$variant(value) => value,
            other => panic!("expected {}, got {other:?}", stringify!($variant)),
        }
    };
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}
fn test_connection_state() -> ConnectionState {
    let (kill_tx, _) = mpsc::channel(1);
    ConnectionState {
        instance_lock: None,
        kill_tx,
        token: Zeroizing::new("ab".repeat(32)),
        inactivity_timeout: Arc::new(AtomicU64::new(0)),
        stopping: Arc::new(AtomicBool::new(false)),
        background_error: Arc::new(Mutex::new(None)),
        system_lock: None,
        password_history_limit: 10,
        trash_retention_days: 0,
        status_subscribers: Arc::new(Semaphore::new(MAX_STATUS_SUBSCRIBERS)),
        budgets: Arc::default(),
        channels: Arc::new(Semaphore::new(crate::protocol::channel::MAX_CHANNELS)),
        shutdown: Arc::new(tokio::sync::watch::Sender::new(false)),
        channel_idle: Duration::from_secs(crate::protocol::channel::CHANNEL_IDLE_SECONDS),
        unlock_throttle: Arc::default(),
        ssh_approvals: Arc::default(),
        passkey_approvals: Arc::default(),
    }
}
fn test_worker(session: VaultSession, state: &ConnectionState) -> VaultWorker {
    VaultWorker::start(
        session,
        Arc::clone(&state.inactivity_timeout),
        Arc::clone(&state.background_error),
    )
}
fn session(vault: Vault) -> VaultSession {
    VaultSession::unlock(vault, crate::encryption::synthetic_session(42, true))
}
async fn send(stream: &mut TcpStream, token: &str, request: RequestEnvelope) -> RpcResponse {
    stream.write_all(SECURE_PREFACE).await.unwrap();
    let mut hello = [0; SECURE_HELLO_LEN];
    stream.read_exact(&mut hello).await.unwrap();
    let keys = verify_server_hello(token, &hello).unwrap();
    let bytes = Zeroizing::new(rmp_serde::to_vec_named(&request).unwrap());
    stream
        .write_all(&encrypt_record(&keys.request, &bytes).unwrap())
        .await
        .unwrap();
    let mut encrypted = Vec::new();
    stream.read_to_end(&mut encrypted).await.unwrap();
    let plaintext =
        Zeroizing::new(decrypt_record_stream(&keys.response, &encrypted, 1024 * 1024).unwrap());
    decode_responses(&plaintext).unwrap()
}
/// Serves one encrypted connection on `worker` and returns its response.
async fn request_over_tcp(
    state: &ConnectionState,
    worker: VaultWorker,
    request: RequestEnvelope,
) -> RpcResponse {
    let (mut client, server) = tcp_pair().await;
    let task = tokio::spawn(handle_connection(server, state.clone(), worker));
    let response = send(&mut client, &state.token, request).await;
    task.await.unwrap();
    response
}
/// Accepts connections like the server loop and returns an authenticated client
/// for them, its token directory, and each accepted connection's task.
async fn serve_authenticated_clients(
    state: &ConnectionState,
    worker: VaultWorker,
) -> (
    crate::client::AuthenticatedClient,
    tempfile::TempDir,
    mpsc::UnboundedReceiver<tokio::task::JoinHandle<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted) = mpsc::unbounded_channel();
    let accept_state = state.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let task = tokio::spawn(handle_connection(
                stream,
                accept_state.clone(),
                worker.clone(),
            ));
            let _ = accepted_tx.send(task);
        }
    });
    let root = tempfile::tempdir().unwrap();
    let mut client = crate::client::AuthenticatedClient::new(port);
    client.token_path = root.path().join("token");
    std::fs::write(&client.token_path, state.token.as_str()).unwrap();
    (client, root, accepted)
}
/// Execute an ordinary command directly on the owner; reviewed envelopes stay
/// explicit at their call sites, and TCP tests use `request_over_tcp` instead.
async fn execute(
    worker: &VaultWorker,
    state: &ConnectionState,
    command: ServerCommand,
) -> outcome::CommandOutcome {
    worker
        .execute(state.clone(), RequestEnvelope::new(command))
        .await
}

async fn dispatch(vault: Vault, command: ServerCommand, locked: bool) -> RpcResponse {
    let state = test_connection_state();
    let worker = test_worker(
        if locked {
            VaultSession::Locked
        } else {
            session(vault)
        },
        &state,
    );
    let mut request = RequestEnvelope::new(command);
    if matches!(
        request.command,
        ServerCommand::BrowserLogin { .. }
            | ServerCommand::BrowserAutofillItem(_)
            | ServerCommand::BrowserAuthenticatorData { .. }
    ) {
        request.expected_session = worker.session_id();
        request.expected_revision = worker
            .with_session(|live| live.vault().and_then(|v| v.revision(1)))
            .await
            .unwrap();
        if request.expected_session.is_none() {
            request.expected_session = Some("0".repeat(64));
            request.expected_revision = Some(1);
        }
    }
    request_over_tcp(&state, worker, request).await
}
fn response_text(response: &RpcResponse) -> String {
    serde_json::to_string(&response.payload).unwrap()
}
fn sample_vault() -> Vault {
    Vault::from_entries(
        vec![VaultEntry {
            id: 1,
            name: "Account".into(),
            password: "synthetic-secret".into(),
            url: Some("https://example.com".into()),
            ..Default::default()
        }],
        None,
    )
}

fn duo_vault() -> Vault {
    let private = crate::duo::crypto::new_key().unwrap();
    let mut vault = sample_vault();
    vault.set_test_duo(
        1,
        DuoCredentials {
            host: "api-test.duosecurity.com".into(),
            akey: "synthetic".into(),
            pkey: "synthetic".into(),
            private_key: crate::duo::crypto::private_pem(&private)
                .unwrap()
                .to_string()
                .into(),
        },
    );
    vault
}

/// Hold the owner until released, with a barrier proving it has entered the job.
async fn hold_worker(
    worker: &VaultWorker,
) -> (std::sync::mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (release, held) = std::sync::mpsc::channel();
    let (entered, holding) = tokio::sync::oneshot::channel();
    let worker = worker.clone();
    let holder = tokio::spawn(async move {
        worker
            .with_session(move |_| {
                entered.send(()).unwrap();
                held.recv().unwrap();
            })
            .await
            .unwrap();
    });
    holding.await.unwrap();
    (release, holder)
}

#[tokio::test]
async fn history_and_trash_use_typed_records_without_exposing_secrets() {
    let mut vault = sample_vault();
    vault
        .update_entry_with_limit(
            EntryUpdate {
                target: Target::Id(1),
                update: EntryChanges::default(),
                password: Some("replacement-secret".into()),
            },
            &mut VaultCredentials::default(),
            10,
        )
        .unwrap();
    let response = dispatch(vault.clone(), ServerCommand::History(Target::Id(1)), false).await;
    let ResponsePayload::History(history) = &response.payload else {
        panic!("history must use its typed response");
    };
    assert_eq!(history.history.len(), 1);
    assert!(crate::clock::parse(&history.history[0]).is_some());
    let json = response.payload.into_json();
    assert!(json["history"].is_array());
    assert!(!json.to_string().contains("secret"));

    vault
        .delete_entry(Target::Id(1), &mut VaultCredentials::default())
        .unwrap();
    let response = dispatch(vault, ServerCommand::Trash, false).await;
    let ResponsePayload::Trash(trash) = &response.payload else {
        panic!("trash must use its typed response");
    };
    assert_eq!(trash.trash.len(), 1);
    assert_eq!(trash.trash[0].id, 1);
    let json = response.payload.into_json();
    assert_eq!(json["trash"][0]["name"], "Account");
    assert_eq!(json["trash"][0]["kind"], "login");
    assert!(!json.to_string().contains("secret"));
}

#[tokio::test]
async fn displayed_trash_ids_select_the_same_items_for_restore_and_purge() {
    let state = test_connection_state();
    let vault = Vault::from_entries(
        [3, 17, 42]
            .into_iter()
            .map(|id| VaultEntry {
                id,
                name: format!("Item {id}"),
                password: "synthetic-secret".into(),
                ..Default::default()
            })
            .collect(),
        None,
    );
    let worker = test_worker(session(vault), &state);
    for id in [17, 42] {
        let result = execute(&worker, &state, ServerCommand::Delete(Target::Id(id))).await;
        assert_eq!(result.response().code, 0);
    }
    let result = execute(&worker, &state, ServerCommand::Trash).await;
    let listing = crate::client::render_response(Default::default(), &result.response().payload);
    let ids: Vec<usize> = listing
        .lines()
        .filter_map(|line| line.strip_prefix('#'))
        .map(|id| id.split_once(' ').unwrap().0.parse().unwrap())
        .collect();
    assert_eq!(ids, [17, 42]);
    assert!(listing.contains("pm restore --id"));

    for command in [
        ServerCommand::RestoreTrash(ids[0]),
        ServerCommand::PurgeTrash(Some(ids[1])),
    ] {
        let result = execute(&worker, &state, command).await;
        assert_eq!(result.response().code, 0);
    }
    worker
        .with_session(|session| {
            let vault = session.vault().unwrap();
            assert!(vault.management_item(3, false).is_ok());
            assert!(vault.management_item(17, false).is_ok());
            assert!(vault.management_item(42, false).is_err());
            assert!(vault.view_trash().is_empty());
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn shutdown_rejects_already_authenticated_connections() {
    let mut state = test_connection_state();
    let (kill_tx, mut kill_rx) = mpsc::channel(1);
    state.kill_tx = kill_tx;
    let worker = test_worker(VaultSession::Locked, &state);
    let (mut delayed, server) = tcp_pair().await;
    let task = tokio::spawn(handle_connection(server, state.clone(), worker.clone()));
    delayed.write_all(SECURE_PREFACE).await.unwrap();
    let mut hello = [0; SECURE_HELLO_LEN];
    delayed.read_exact(&mut hello).await.unwrap();
    let keys = verify_server_hello(&state.token, &hello).unwrap();
    let result = execute(&worker, &state, ServerCommand::Kill).await;
    assert!(matches!(result.effect, CommandEffect::StopServer));
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("must-not-create.key");
    let request = RequestEnvelope::new(ServerCommand::New(PasswordType::Key(
        key_path.display().to_string(),
    )));
    let bytes = rmp_serde::to_vec_named(&request).unwrap();
    delayed
        .write_all(&encrypt_record(&keys.request, &bytes).unwrap())
        .await
        .unwrap();
    let mut encrypted = vec![];
    delayed.read_to_end(&mut encrypted).await.unwrap();
    let plaintext = decrypt_record_stream(&keys.response, &encrypted, 4096).unwrap();
    assert_eq!(
        decode_responses(&plaintext).unwrap().code,
        ResponseCode::Failure as i32
    );
    assert!(!key_path.exists());
    assert!(kill_rx.try_recv().is_err());
    task.await.unwrap();
}

#[test]
fn unlock_succeeds_and_warns_when_purging_expired_trash_fails() {
    init_test_data_dir();
    let mut state = test_connection_state();
    state.trash_retention_days = 30;
    let credentials = || crate::encryption::synthetic_session(42, true);
    for (fault, warning, purged) in [
        (0, None, true),
        (1, Some("Could not purge expired trash"), false),
        (2, Some("may not be durable"), true),
    ] {
        let filename = format!("{}.enc", hex::encode(rand::random::<[u8; 16]>()));
        let mut vault = Vault::from_entries(
            vec![VaultEntry {
                id: 1,
                name: "Expired".into(),
                ..Default::default()
            }],
            None,
        );
        vault.set_test_trashed(1, "2020-01-01T00:00:00Z");
        vault.install_test_fixture(&filename);
        *state.background_error.blocking_lock() = Some("stale warning".into());
        let mut session = VaultSession::Locked;
        crate::vault::with_write_fault(fault, || {
            commands::install_unlocked(&state, &mut session, vault, credentials())
        })
        .unwrap();
        assert!(!session.is_locked(), "fault {fault} must still unlock");
        let current = state.background_error.blocking_lock().clone();
        match warning {
            None => assert_eq!(current, None),
            Some(text) => assert!(current.unwrap().contains(text), "fault {fault}"),
        }
        assert_eq!(
            session.vault().unwrap().revision(1).is_none(),
            purged,
            "fault {fault}"
        );
    }
}

#[test]
fn mutation_responses_preserve_precommit_and_committed_durability_states() {
    init_test_data_dir();
    let filename = format!("{}.enc", hex::encode(rand::random::<[u8; 16]>()));
    let path = data_dir().join(&filename);
    let vault = Vault::from_entries(
        vec![VaultEntry {
            id: 1,
            name: "Account".into(),
            password: "before".into(),
            ..Default::default()
        }],
        Some(filename),
    );
    let mut session = session(vault);
    let state = test_connection_state();
    for (fault, code, expected) in [
        (1, ResponseCode::Failure, "before"),
        (2, ResponseCode::Durability, "after"),
    ] {
        let command = ServerCommand::Update(TypedUpdate::from(EntryUpdate {
            target: Target::Id(1),
            update: EntryChanges::default(),
            password: Some("after".into()),
        }));
        let outcome = crate::vault::with_write_fault(fault, || {
            execute_command(state.clone(), command, &mut session)
        });
        assert_eq!(outcome.response().code, code as i32);
        assert_eq!(
            session
                .vault()
                .unwrap()
                .get_secret(&Target::Id(1))
                .unwrap()
                .as_str(),
            expected
        );
        assert!(path.exists(), "a named fixture is saved when it is created");
    }
    // The final committed key remains usable for a subsequent durable mutation.
    let result = execute_command(
        state,
        ServerCommand::Update(TypedUpdate::from(EntryUpdate {
            target: Target::Id(1),
            update: EntryChanges {
                name: Some("Updated".into()),
                ..Default::default()
            },
            password: None,
        })),
        &mut session,
    );
    assert_eq!(result.response().code, 0);
    fs::remove_file(path).unwrap();
}

#[test]
fn typed_authenticators_preserve_hotp_consumption_and_totp_read_semantics() {
    let mut vault = sample_vault();
    vault.set_test_totp(
        1,
        "otpauth://hotp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0",
    );
    let mut live = session(vault);
    let state = test_connection_state();
    let before = live.vault().unwrap().vault_revision();
    let rejected = execute_command(
        state.clone(),
        ServerCommand::Totp(TotpCommand::Watch {
            target: Target::Id(1),
            copy_timeout: None,
        }),
        &mut live,
    );
    assert_ne!(rejected.response().code, 0);
    assert_eq!(live.vault().unwrap().vault_revision(), before);
    for (counter, code) in [(0, "755224"), (1, "287082")] {
        let result = execute_command(
            state.clone(),
            ServerCommand::AuthenticatorData(Target::Id(1)),
            &mut live,
        );
        let ResponsePayload::Authenticator(data) = &result.response().payload else {
            panic!("expected structured code")
        };
        assert!(data.valid());
        assert_eq!(data.code, code);
        assert_eq!(data.counter, Some(counter));
        assert_eq!(data.expires_in, None);
    }
    let configured = execute_command(
        state.clone(),
        ServerCommand::Totp(TotpCommand::Set {
            target: Target::Id(1),
            configuration: "otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        }),
        &mut live,
    );
    assert_eq!(configured.response().code, 0);
    let before = live.vault().unwrap().vault_revision();
    let result = execute_command(
        state,
        ServerCommand::Totp(TotpCommand::Watch {
            target: Target::Id(1),
            copy_timeout: None,
        }),
        &mut live,
    );
    let data = payload!(&result.response().payload, Authenticator);
    assert!(data.valid());
    assert_eq!(data.mode, "totp");
    assert!(data.expires_in.unwrap() <= 30);
    assert_eq!(live.vault().unwrap().vault_revision(), before);
}

#[tokio::test]
async fn browser_reads_require_unlock_and_site_selection() {
    for (command, locked, code, secret) in [
        (
            ServerCommand::BrowserLogins("https://example.com".into()),
            false,
            ResponseCode::Success,
            false,
        ),
        (
            ServerCommand::BrowserLogin {
                domain: "https://example.com".into(),
                id: 1,
            },
            false,
            ResponseCode::Success,
            true,
        ),
        (
            ServerCommand::BrowserLogin {
                domain: "https://attacker.example".into(),
                id: 1,
            },
            false,
            ResponseCode::NotFound,
            false,
        ),
        (
            ServerCommand::BrowserLogin {
                domain: "https://example.com".into(),
                id: 1,
            },
            true,
            ResponseCode::Conflict,
            false,
        ),
        (
            ServerCommand::BrowserLogins("https://example.com".into()),
            true,
            ResponseCode::Failure,
            false,
        ),
        (
            ServerCommand::BrowserDuoItems("https://api-test.duosecurity.com".into()),
            true,
            ResponseCode::Failure,
            false,
        ),
    ] {
        let response = dispatch(sample_vault(), command, locked).await;
        assert_eq!(response.code, code as i32);
        assert_eq!(
            response_text(&response).contains("synthetic-secret"),
            secret
        );
    }
}

#[tokio::test]
async fn custom_fields_are_redacted_or_explicitly_revealed() {
    for (command, locked, code, visible) in [
        (
            ServerCommand::Get {
                target: Target::Id(1),
                copy_timeout: 0,
                reveal_secrets: false,
            },
            false,
            ResponseCode::Success,
            false,
        ),
        (
            ServerCommand::Get {
                target: Target::Id(1),
                copy_timeout: 0,
                reveal_secrets: true,
            },
            false,
            ResponseCode::Success,
            true,
        ),
        (
            ServerCommand::GetField {
                target: Target::Id(1),
                name: "RECOVERY-CODE".into(),
                copy_timeout: None,
            },
            false,
            ResponseCode::Success,
            true,
        ),
        (
            ServerCommand::GetField {
                target: Target::Id(1),
                name: "missing".into(),
                copy_timeout: None,
            },
            false,
            ResponseCode::NotFound,
            false,
        ),
        (
            ServerCommand::GetField {
                target: Target::Id(1),
                name: "recovery-code".into(),
                copy_timeout: Some(0),
            },
            false,
            ResponseCode::InvalidInput,
            false,
        ),
        (
            ServerCommand::Get {
                target: Target::Id(1),
                copy_timeout: 0,
                reveal_secrets: true,
            },
            true,
            ResponseCode::Failure,
            false,
        ),
    ] {
        let mut vault = sample_vault();
        vault.set_test_metadata(
            1,
            ItemKind::Login,
            vec![],
            vec![CustomField {
                name: "recovery-code".into(),
                value: "synthetic-field-secret".into(),
                secret: true,
            }],
        );
        let response = dispatch(vault, command, locked).await;
        assert_eq!(response.code, code as i32);
        assert_eq!(
            response_text(&response).contains("synthetic-field-secret"),
            visible
        );
    }
}

#[tokio::test]
async fn status_and_error_classification_are_typed_and_correlated() {
    let state = test_connection_state();
    *state.background_error.lock().await = Some("cleanup warning".into());
    let worker = test_worker(VaultSession::Locked, &state);
    let request = RequestEnvelope::new(ServerCommand::Status);
    let id = request.request_id.clone();
    let response = request_over_tcp(&state, worker, request).await;
    assert_eq!(response.request_id, Some(id));
    let status = payload!(response.payload, Status);
    assert!(status.locked);
    assert_eq!(status.warning.as_deref(), Some("cleanup warning"));
    let (mut client, mut server) = tcp_pair().await;
    let response_key = [42; 32];
    deliver_responses(
        Some(RpcResponse::message(
            ResponseCode::NotFound,
            "wording without classification keywords",
        )),
        &mut server,
        &response_key,
    )
    .await
    .unwrap();
    server.shutdown().await.unwrap();
    let mut bytes = vec![];
    client.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(
        decode_responses(&decrypt_record_stream(&response_key, &bytes, 4096).unwrap())
            .unwrap()
            .code,
        ResponseCode::NotFound as i32
    );
}

#[tokio::test]
async fn mutation_ids_deduplicate_and_conflicting_arguments_fail() {
    let state = test_connection_state();
    let mut vault = sample_vault();
    vault.set_test_totp(
        1,
        "otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0",
    );
    let worker = test_worker(session(vault), &state);
    let request = || {
        RequestEnvelope::new(ServerCommand::AuthenticatorData(Target::Id(1)))
            .with_operation(Some("same-operation".into()), None)
    };
    let first = worker.execute(state.clone(), request()).await;
    assert_eq!(
        first.response().operation.as_ref().unwrap().state,
        OperationState::Committed
    );
    let repeated = worker.execute(state.clone(), request()).await;
    assert_eq!(repeated.response().code, 0);
    for response in [&first.response(), &repeated.response()] {
        let code = payload!(&response.payload, Authenticator);
        assert_eq!(code.counter, Some(0));
        assert_eq!(code.code, "755224");
    }
    let next = execute(
        &worker,
        &state,
        ServerCommand::AuthenticatorData(Target::Id(1)),
    )
    .await;
    let code = payload!(&next.response().payload, Authenticator);
    assert_eq!(
        code.counter,
        Some(1),
        "replaying an operation must not consume another counter"
    );
    let conflicting = RequestEnvelope::new(ServerCommand::AuthenticatorData(Target::Id(2)))
        .with_operation(Some("same-operation".into()), None);
    assert_eq!(
        worker
            .execute(state.clone(), conflicting)
            .await
            .response()
            .code,
        ResponseCode::Conflict as i32
    );
    let result = execute(
        &worker,
        &state,
        ServerCommand::OperationStatus("same-operation".into()),
    )
    .await;
    let receipt = payload!(&result.response().payload, Operation);
    assert_eq!(receipt.state, OperationState::Committed);
}

#[tokio::test]
async fn expected_revisions_prevent_overlapping_editor_writes() {
    let state = test_connection_state();
    let vault = sample_vault();
    let revision = vault.revision(1).unwrap();
    let worker = test_worker(session(vault), &state);
    let update = |name: &str| {
        ServerCommand::Update(TypedUpdate::from(EntryUpdate {
            target: Target::Id(1),
            update: EntryChanges {
                name: Some(name.into()),
                ..Default::default()
            },
            password: None,
        }))
    };
    let first = RequestEnvelope::new(update("First"))
        .with_operation(Some("editor-one".into()), Some(revision));
    assert_eq!(
        worker.execute(state.clone(), first).await.response().code,
        0
    );
    let second = RequestEnvelope::new(update("Second"))
        .with_operation(Some("editor-two".into()), Some(revision));
    let conflict = worker.execute(state.clone(), second).await;
    assert_eq!(conflict.response().code, ResponseCode::Conflict as i32);
    // The session did not change, so editors keep their unsaved edits for review.
    assert!(worker.session_id().is_some());
    assert_eq!(conflict.response().session_id, worker.session_id());
    let rejected = execute(
        &worker,
        &state,
        ServerCommand::OperationStatus("editor-two".into()),
    )
    .await;
    let receipt = payload!(&rejected.response().payload, Operation);
    assert_eq!(receipt.state, OperationState::Failed);
    assert_eq!(
        worker
            .with_session(|s| s.vault().unwrap().management_item(1, false).unwrap().name)
            .await
            .unwrap(),
        "First"
    );
}

#[tokio::test]
async fn operation_outcomes_are_explicitly_unknown_after_worker_restart() {
    let state = test_connection_state();
    let worker = test_worker(VaultSession::Locked, &state);
    let result = execute(
        &worker,
        &state,
        ServerCommand::OperationStatus("previous-daemon-operation".into()),
    )
    .await;
    let receipt = payload!(&result.response().payload, Operation);
    assert_eq!(receipt.state, OperationState::Unknown);
}

#[tokio::test]
async fn os_lock_discards_session_and_inactivity_does_not_need_a_writable_store() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let callback = worker.system_lock_handler();
    let event = callback.clone();
    tokio::task::spawn_blocking(move || event()).await.unwrap();
    // An item-lane barrier proves the earlier control message finished.
    assert!(worker.with_session(|s| s.is_locked()).await.unwrap());
    assert!(worker.is_locked());
    // Another OS event while locked must not wipe an unrelated warning.
    *state.background_error.lock().await = Some("Could not purge expired trash".into());
    tokio::task::spawn_blocking(move || callback())
        .await
        .unwrap();
    worker.with_session(|_| ()).await.unwrap();
    assert_eq!(
        state.background_error.lock().await.as_deref(),
        Some("Could not purge expired trash")
    );
    // Locking never writes: it works even after the vault's files are gone.
    init_test_data_dir();
    let filename = format!("{}.enc", hex::encode(rand::random::<[u8; 16]>()));
    let vault = Vault::from_entries(
        vec![VaultEntry {
            id: 1,
            password: "synthetic".into(),
            ..Default::default()
        }],
        Some(filename.clone()),
    );
    std::fs::remove_dir_all(data_dir().join(format!("{filename}.storage"))).unwrap();
    std::fs::remove_file(data_dir().join(&filename)).unwrap();
    let mut live = session(vault);
    lock_session(&mut live).unwrap();
    assert!(live.is_locked());
}
#[test]
fn test_server_info_zeroize_restores_locked_defaults() {
    let defaults = ServerInfo::default();
    assert!(defaults.is_locked());
    for credential in [
        PasswordType::Password("secret".into()),
        PasswordType::Key("key.pem".into()),
    ] {
        let mut info = VaultCredentials::from(credential);
        info.zeroize();
        assert!(info.is_locked());
    }
}

#[test]
fn test_password_type_zeroize_password_and_key() {
    for mut credential in [
        PasswordType::Password("secret_password".into()),
        PasswordType::Key("secret_key.pem".into()),
    ] {
        let original_variant = std::mem::discriminant(&credential);
        credential.zeroize();
        assert_eq!(std::mem::discriminant(&credential), original_variant);
        match &credential {
            PasswordType::Password(value) | PasswordType::Key(value) => assert!(value.is_empty()),
        }
    }
}

#[test]
fn default_address_uses_the_loopback_interface() {
    assert_eq!(server_addr(DEFAULT_PORT).to_string(), "127.0.0.1:7878");
}

#[test]
fn session_token_rotation_replaces_old_tokens_and_cleanup_is_generation_safe() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(TOKEN_FILE);
    let mut first = rotate_token_file(&path).unwrap();
    let mut second = rotate_token_file(&path).unwrap();
    for token in [&first, &second] {
        assert_eq!(token.len(), TOKEN_HEX_LEN);
        assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    assert_ne!(first, second);
    assert_eq!(fs::read_to_string(&path).unwrap(), *second);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    remove_token_file_if_current(&path, &first);
    assert!(path.exists());
    remove_token_file_if_current(&path, &second);
    assert!(!path.exists());
    first.zeroize();
    second.zeroize();
}

#[tokio::test]
async fn authenticated_tcp_protocol_decodes_complete_and_fragmented_commands() {
    for fragmented in [false, true] {
        let token = "a".repeat(TOKEN_HEX_LEN);
        let (mut client, mut server) = tcp_pair().await;
        let server_token = token.clone();
        let task = tokio::spawn(async move { handler(&mut server, &server_token).await });
        if fragmented {
            // A valid but incomplete preface must remain pending, not be rejected.
            client.write_all(&SECURE_PREFACE[..1]).await.unwrap();
            let mut byte = [0u8; 1];
            assert!(
                tokio::time::timeout(Duration::from_millis(20), client.read_exact(&mut byte))
                    .await
                    .is_err(),
                "incomplete preface was rejected"
            );
            for byte in &SECURE_PREFACE[1..] {
                client.write_all(&[*byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        } else {
            client.write_all(SECURE_PREFACE).await.unwrap();
        }
        let mut hello = [0u8; SECURE_HELLO_LEN];
        client.read_exact(&mut hello).await.unwrap();
        let keys = verify_server_hello(&token, &hello).unwrap();
        let command = ServerCommand::Status;
        let encoded = rmp_serde::to_vec_named(&RequestEnvelope::new(command)).unwrap();
        let request = encrypt_record(&keys.request, &encoded).unwrap();
        let chunk_size = if fragmented { 3 } else { request.len() };
        for chunk in request.chunks(chunk_size) {
            client.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        let parsed = task.await.unwrap();
        assert!(
            matches!(
                parsed,
                Some(AuthenticatedRequest {
                    request: RequestEnvelope {
                        command: ServerCommand::Status,
                        ..
                    },
                    ..
                })
            ),
            "command was not decoded; fragmented={fragmented}"
        );
    }
}

#[tokio::test]
async fn tcp_protocol_authenticates_before_commands_and_rejects_invalid_messages() {
    let token = "a".repeat(TOKEN_HEX_LEN);
    for (label, preface) in [
        ("invalid version", b"PMS1".as_slice()),
        ("truncated", b"PMS".as_slice()),
        ("empty", b"".as_slice()),
    ] {
        let (mut client, mut server) = tcp_pair().await;
        client.write_all(preface).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(
            handler(&mut server, &token).await.is_none(),
            "{label} preface was accepted"
        );
    }
    let (mut client, mut server) = tcp_pair().await;
    let server_token = token.clone();
    let task = tokio::spawn(async move { handler(&mut server, &server_token).await });
    client.write_all(SECURE_PREFACE).await.unwrap();
    let mut hello = [0u8; SECURE_HELLO_LEN];
    client.read_exact(&mut hello).await.unwrap();
    assert!(verify_server_hello(&"b".repeat(TOKEN_HEX_LEN), &hello).is_none());
    client.shutdown().await.unwrap();
    assert!(task.await.unwrap().is_none());

    for (label, length, memory_kib) in [
        ("oversized record", MAX_TCP_MSG + 17, REQUEST_MEMORY_KIB),
        ("exhausted memory budget", MAX_TCP_MSG + 16, 1),
    ] {
        let (mut client, mut server) = tcp_pair().await;
        let server_token = token.clone();
        let task = tokio::spawn(async move {
            let budget = Semaphore::new(memory_kib);
            let command = handle_tcp_with_budget(&mut server, &server_token, &budget).await;
            assert_eq!(budget.available_permits(), memory_kib);
            command
        });
        client.write_all(SECURE_PREFACE).await.unwrap();
        client.read_exact(&mut hello).await.unwrap();
        let mut header = [0; SECURE_RECORD_HEADER_LEN];
        header[24..].copy_from_slice(&(length as u32).to_be_bytes());
        client.write_all(&header).await.unwrap();
        // Send no body: both limits must reject the header immediately.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_none(),
            "{label} was accepted"
        );
    }

    let (mut client, mut server) = tcp_pair().await;
    let server_token = token.clone();
    let task = tokio::spawn(async move { handler(&mut server, &server_token).await });
    client.write_all(SECURE_PREFACE).await.unwrap();
    client.read_exact(&mut hello).await.unwrap();
    let keys = verify_server_hello(&token, &hello).unwrap();
    let mut command =
        rmp_serde::to_vec_named(&RequestEnvelope::new(ServerCommand::Status)).unwrap();
    command.push(0);
    let request = encrypt_record(&keys.request, &command).unwrap();
    client.write_all(&request).await.unwrap();
    assert!(task.await.unwrap().is_none());
}

#[test]
fn request_memory_budget_accounts_for_buffers_and_releases_reservations() {
    let budget = Semaphore::new(4);
    let permit = reserve_request_memory(&budget, 1024).unwrap();
    assert_eq!(budget.available_permits(), 2);
    assert!(reserve_request_memory(&budget, 1025).is_none());
    assert!(reserve_request_memory(&budget, usize::MAX).is_none());
    drop(permit);
    assert_eq!(budget.available_permits(), 4);
    let permit = reserve_request_memory(&budget, 2048).unwrap();
    assert_eq!(budget.available_permits(), 0);
    drop(permit);
    assert_eq!(budget.available_permits(), 4);
}

#[tokio::test]
async fn asynchronous_audit_reply_keeps_the_unlocked_session_over_encrypted_tcp() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let expected_session = worker.session_id();
    assert!(expected_session.is_some());
    let mut request = RequestEnvelope::new(ServerCommand::Audit(Default::default()));
    request.expected_session = expected_session.clone();
    let response = request_over_tcp(&state, worker, request).await;
    assert_eq!(response.code, ResponseCode::Success as i32);
    assert!(matches!(response.payload, ResponsePayload::Audit(_)));
    assert_eq!(response.session_id, expected_session);
}

#[tokio::test]
async fn duo_poll_preserves_session_through_async_completion_and_encrypted_delivery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let http = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        let body = serde_json::to_vec(&serde_json::json!({
            "stat": "OK", "response": { "transactions": [{
                "urgid": "synthetic-request", "type": "Login",
                "expiration": crate::clock::unix_seconds() + 120,
                "step_up_code_info": { "num_digits": 3 }
            }] }
        }))
        .unwrap();
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(&body).await.unwrap();
    });
    let vault = duo_vault();
    let state = test_connection_state();
    let worker = test_worker(session(vault), &state);
    let expected_session = worker.session_id();
    assert!(expected_session.is_some());
    let mut request = RequestEnvelope::new(ServerCommand::Duo(DuoCommand::Requests {
        target: Target::Id(1),
    }));
    request.expected_session = expected_session.clone();
    let mut result = worker.execute(state, request).await;
    let CommandEffect::Deferred(crate::operations::Deferred::Duo(prepared)) = &mut result.effect
    else {
        panic!("Duo polling must defer its network response");
    };
    assert!(result.reply.is_none());
    // Replace only the remote transport. Session capture, parsing, completion,
    // response encryption, and decoding use the production path.
    prepared.request = crate::duo::PreparedRequest::mock_get(&format!("http://{address}/requests"));
    let result = finish_external_effect(result, worker, Arc::default(), None).await;
    http.await.unwrap();
    let (mut client, mut server) = tcp_pair().await;
    let response_key = [17; 32];
    let delivery = tokio::spawn(async move {
        deliver_responses(result.reply, &mut server, &response_key)
            .await
            .unwrap();
    });
    let mut encrypted = vec![];
    client.read_to_end(&mut encrypted).await.unwrap();
    delivery.await.unwrap();
    let plaintext =
        Zeroizing::new(decrypt_record_stream(&response_key, &encrypted, 1024 * 1024).unwrap());
    let response = decode_responses(&plaintext).unwrap();
    assert_eq!(response.code, ResponseCode::Success as i32);
    assert_eq!(response.session_id, expected_session);
    let requests = payload!(response.payload, DuoRequests);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].id, "synthetic-request");
    assert!(!requests[0].fingerprint.is_empty());
}

#[tokio::test]
async fn asynchronous_results_cannot_survive_a_lock_or_be_relabelled_with_a_new_session() {
    for unlock_again in [false, true] {
        let state = test_connection_state();
        let worker = test_worker(session(sample_vault()), &state);
        let original_session = worker.session_id();
        let result = execute(&worker, &state, ServerCommand::Audit(Default::default())).await;
        assert!(matches!(
            result.effect,
            CommandEffect::Deferred(crate::operations::Deferred::Audit(..))
        ));
        worker
            .with_session(move |live| {
                live.lock();
                if unlock_again {
                    *live = session(sample_vault());
                }
            })
            .await
            .unwrap();
        assert_ne!(worker.session_id(), original_session);
        let result = finish_external_effect(result, worker, Arc::default(), None).await;
        assert!(result.reply.is_some());
        assert_eq!(result.response().code, ResponseCode::Conflict as i32);
        assert!(matches!(
            result.response().payload,
            ResponsePayload::Message(_)
        ));
        assert_eq!(result.response().session_id, original_session);
    }
}

#[tokio::test]
async fn weak_lists_score_outside_the_vault_queue_and_reuse_cached_scores() {
    let vault = Vault::from_entries(
        vec![
            VaultEntry {
                id: 1,
                name: "Weak".into(),
                password: "password1".into(),
                ..Default::default()
            },
            VaultEntry {
                id: 2,
                name: "Strong".into(),
                password: "Zq8!vR2#mW5$kT9&-synthetic-strong".into(),
                ..Default::default()
            },
            VaultEntry {
                id: 3,
                name: "Reused weak".into(),
                password: "password1".into(),
                ..Default::default()
            },
        ],
        None,
    );
    let weak = || {
        ServerCommand::List(SearchFilter {
            list: ListOptions {
                weak: true,
                ..Default::default()
            },
            ..Default::default()
        })
    };
    let ids = |result: &outcome::CommandOutcome| match &result.response().payload {
        ResponsePayload::ItemPage(page) => {
            page.items.iter().map(|item| item.id).collect::<Vec<_>>()
        }
        other => panic!("unexpected payload {other:?}"),
    };
    let state = test_connection_state();
    let worker = test_worker(session(vault), &state);
    let result = execute(&worker, &state, weak()).await;
    assert!(matches!(
        result.effect,
        CommandEffect::Deferred(crate::operations::Deferred::WeakList(..))
    ));
    let result = finish_external_effect(result, worker.clone(), Arc::default(), None).await;
    assert_eq!(result.response().code, ResponseCode::Success as i32);
    assert_eq!(ids(&result), vec![1, 3]);

    // Scores are cached for the session, so the next list answers on the queue.
    let cached = execute(&worker, &state, weak()).await;
    assert!(matches!(cached.effect, CommandEffect::None));
    assert_eq!(ids(&cached), vec![1, 3]);

    // A lock while scoring discards the work instead of answering for a new session.
    let fresh = test_worker(session(sample_vault()), &state);
    let result = execute(&fresh, &state, weak()).await;
    fresh.with_session(|live| live.lock()).await.unwrap();
    let result = finish_external_effect(result, fresh, Arc::default(), None).await;
    assert!(result.reply.is_some());
    assert_eq!(result.response().code, ResponseCode::Conflict as i32);
}

#[tokio::test]
async fn slow_duo_network_job_allows_lock_and_cannot_return_stale_review() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = tokio::sync::oneshot::channel();
    let http = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        started.send(()).unwrap();
        wait.await.unwrap();
        let body = br#"{"stat":"OK","response":{"transactions":[]}}"#;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.write_all(body).await.unwrap();
    });
    let vault = duo_vault();
    let state = test_connection_state();
    let worker = test_worker(session(vault), &state);
    let mut prepared = worker
        .with_session(|session| {
            session.with_unlocked(|vault, key| {
                vault.prepare_duo_poll(
                    DuoCommand::Requests {
                        target: Target::Id(1),
                    },
                    key,
                )
            })
        })
        .await
        .unwrap()
        .unwrap();
    prepared.request = crate::duo::PreparedRequest::mock_get(&format!("http://{address}/requests"));
    let handle = worker.clone();
    let pending = tokio::spawn(async move {
        let mut reply = None;
        let host = DesktopHost {
            worker: &handle,
            stopping: Arc::default(),
        };
        let session = handle.session_id();
        crate::operations::finish_duo(prepared, &host, session, &mut reply).await;
        reply
    });
    tokio::time::timeout(Duration::from_secs(2), ready)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_millis(250), worker.lock())
        .await
        .expect("network I/O must not prevent vault locking");
    assert!(worker.is_locked());
    release.send(()).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.as_ref().unwrap().code, ResponseCode::Failure as i32);
    assert!(reply.as_ref().unwrap().error_message().contains("locked"));
    http.await.unwrap();
}

#[tokio::test]
async fn published_status_remains_responsive_while_owner_is_busy() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (release, busy) = hold_worker(&worker).await;
    let response = tokio::time::timeout(
        Duration::from_millis(250),
        request_over_tcp(&state, worker, RequestEnvelope::new(ServerCommand::Status)),
    )
    .await
    .expect("status must use nonsecret published state");
    let status = payload!(response.payload, Status);
    assert!(!status.locked);
    release.send(()).unwrap();
    busy.await.unwrap();
}

#[tokio::test]
async fn browser_selections_reject_stale_sessions_revisions_and_unmatched_otp_origins() {
    let state = test_connection_state();
    let mut vault = sample_vault();
    vault.set_test_totp(
        1,
        "otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0",
    );
    let original = vault.clone();
    let worker = test_worker(session(vault), &state);
    let lookup = execute(
        &worker,
        &state,
        ServerCommand::BrowserLogins("https://example.com".into()),
    )
    .await;
    let session_id = lookup.response().session_id.clone().unwrap();
    let items = payload!(&lookup.response().payload, Summaries);
    let revision = items[0].revision;
    let scoped = |command| {
        let mut request = RequestEnvelope::new(command);
        request.expected_revision = Some(revision);
        request.expected_session = Some(session_id.clone());
        request
    };
    let login = || ServerCommand::BrowserLogin {
        domain: "https://example.com".into(),
        id: 1,
    };
    let otp = |domain: &str| ServerCommand::BrowserAuthenticatorData {
        domain: domain.into(),
        id: 1,
    };
    for command in [
        login(),
        otp("https://example.com"),
        ServerCommand::BrowserAutofillItem(1),
    ] {
        let invalid = execute(&worker, &state, command).await;
        assert_eq!(invalid.response().code, ResponseCode::InvalidInput as i32);
    }
    assert_eq!(
        worker
            .execute(state.clone(), scoped(login()))
            .await
            .response()
            .code,
        0
    );
    let denied = worker
        .execute(state.clone(), scoped(otp("https://attacker.example")))
        .await;
    assert_eq!(denied.response().code, ResponseCode::NotFound as i32);
    let allowed = worker
        .execute(state.clone(), scoped(otp("https://example.com")))
        .await;
    let code = payload!(&allowed.response().payload, Authenticator);
    assert_eq!(
        code.counter,
        Some(0),
        "rejected origins must not consume HOTP"
    );
    // HOTP changes the item revision; old non-mutating reads must also fail.
    assert_eq!(
        worker
            .execute(state.clone(), scoped(login()))
            .await
            .response()
            .code,
        ResponseCode::Conflict as i32
    );
    worker.lock().await;
    for replacement in [original, sample_vault()] {
        worker
            .with_session(move |live| *live = session(replacement))
            .await
            .unwrap();
        assert_ne!(worker.session_id().as_deref(), Some(session_id.as_str()));
        for command in [
            login(),
            otp("https://example.com"),
            ServerCommand::BrowserAutofillItem(1),
        ] {
            assert_eq!(
                worker
                    .execute(state.clone(), scoped(command))
                    .await
                    .response()
                    .code,
                ResponseCode::Conflict as i32
            );
        }
        let mut write = RequestEnvelope::new(ServerCommand::Delete(Target::Id(1)));
        write.expected_session = Some(session_id.clone());
        assert_eq!(
            worker.execute(state.clone(), write).await.response().code,
            ResponseCode::Conflict as i32
        );
        assert!(
            worker
                .with_session(|live| live.vault().unwrap().revision(1).is_some())
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn automatic_browser_lookups_do_not_extend_inactivity() {
    let state = test_connection_state();
    state.inactivity_timeout.store(1, Ordering::Release);
    let worker = test_worker(session(sample_vault()), &state);
    execute(&worker, &state, ServerCommand::GetSecret(Target::Id(1))).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(350)).await;
        for command in [
            ServerCommand::BrowserLogins("https://attacker.example".into()),
            ServerCommand::BrowserAutofill,
            ServerCommand::BrowserDuoItems("https://api-test.duosecurity.com".into()),
        ] {
            assert!(!command.extends_unlock());
            execute(&worker, &state, command).await;
        }
    }
    assert!(
        worker.is_locked(),
        "background detections must not keep an idle vault unlocked"
    );
}

#[tokio::test]
async fn worker_returns_bounded_revision_deltas_and_does_not_replay_them() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let mut request = RequestEnvelope::new(ServerCommand::Delete(Target::Id(1)));
    request.expected_session = worker.session_id();
    let request_bytes = rmp_serde::to_vec_named(&request).unwrap();
    let before = worker.vault_revision().unwrap();
    let response = worker.execute(state.clone(), request).await.reply.unwrap();
    assert_eq!(response.code, 0);
    let changes = response.changes.unwrap();
    assert_eq!(changes.base_revision, before);
    assert_eq!(changes.revision, before + 1);
    assert_eq!(changes.removed, vec![1]);
    assert!(changes.items.is_empty());
    let retried = worker
        .execute(
            state.clone(),
            rmp_serde::from_slice(&request_bytes).unwrap(),
        )
        .await
        .reply
        .unwrap();
    assert!(retried.changes.is_none());
    assert_eq!(worker.vault_revision(), Some(before + 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_subscribers_receive_lock_changes_and_end_when_the_client_leaves() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, mut accepted) = serve_authenticated_clients(&state, worker.clone()).await;

    let unlocked_session = worker.session_id();
    let (first_tx, first) = tokio::sync::oneshot::channel();
    let (locked_tx, locked) = tokio::sync::oneshot::channel();
    let reader = tokio::task::spawn_blocking(move || {
        let mut events = client.status_events().unwrap();
        let status = |response: &crate::protocol::ProtocolResponse| match &response.payload {
            ResponsePayload::Status(status) => status.locked,
            other => panic!("unexpected payload {other:?}"),
        };
        let initial = events.recv().unwrap();
        first_tx
            .send((status(&initial), initial.session_id))
            .unwrap();
        let next = events.recv().unwrap();
        locked_tx.send(status(&next)).unwrap();
        // Dropping the subscription closes the connection.
    });
    let (initially_locked, initial_session) = first.await.unwrap();
    assert!(!initially_locked);
    assert_eq!(initial_session, unlocked_session);
    let subscription = accepted.recv().await.unwrap();

    worker.with_session(|live| live.lock()).await.unwrap();
    let pushed_lock = tokio::time::timeout(Duration::from_secs(1), locked)
        .await
        .expect("a lock is pushed without waiting for a poll")
        .unwrap();
    assert!(pushed_lock);
    reader.await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), subscription)
        .await
        .expect("the server ends a subscription when its client leaves")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_subscribers_receive_warning_changes_without_polling() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker.clone()).await;
    let (records_tx, mut records) = tokio::sync::mpsc::unbounded_channel();
    let reader = tokio::task::spawn_blocking(move || {
        let mut events = client.status_events().unwrap();
        for _ in 0..3 {
            let status = payload!(events.recv().unwrap().payload, Status);
            if records_tx.send(status).is_err() {
                return;
            }
        }
    });
    let wait = Duration::from_millis(1000);
    let initial = records.recv().await.unwrap();
    assert_eq!((initial.warning, initial.cloud_warning), (None, None));

    worker
        .set_cloud_warning(Some("Cloud sync: synthetic".into()))
        .await;
    let pushed = tokio::time::timeout(wait, records.recv())
        .await
        .expect("a cloud warning is pushed at once")
        .unwrap();
    assert_eq!(
        pushed.cloud_warning.as_deref(),
        Some("Cloud sync: synthetic")
    );

    let background = Arc::clone(&state.background_error);
    worker
        .with_session(move |_| *background.blocking_lock() = Some("synthetic warning".into()))
        .await
        .unwrap();
    let pushed = tokio::time::timeout(wait, records.recv())
        .await
        .expect("a background warning is pushed at once")
        .unwrap();
    assert_eq!(pushed.warning.as_deref(), Some("synthetic warning"));
    reader.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_host_streams_pushed_status_until_the_browser_closes_the_port() {
    use std::io::Write;
    // Collects frames; the second flush fails, as writing to a closed port does.
    struct Port {
        bytes: Vec<u8>,
        flushes: usize,
        flushed: std::sync::mpsc::Sender<()>,
    }
    impl Write for Port {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            let _ = self.flushed.send(());
            if self.flushes >= 2 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            Ok(())
        }
    }
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker.clone()).await;
    let (flushed, first) = std::sync::mpsc::channel();
    let host = tokio::task::spawn_blocking(move || {
        let payload =
            serde_json::to_vec(&serde_json::json!({ "id": 7, "action": "statusEvents" })).unwrap();
        let mut input = (payload.len() as u32).to_ne_bytes().to_vec();
        input.extend_from_slice(&payload);
        let mut port = Port {
            bytes: Vec::new(),
            flushes: 0,
            flushed,
        };
        let result = crate::native_messaging::run_with_io(
            &client,
            &mut std::io::Cursor::new(input),
            &mut port,
        );
        (result, port.bytes)
    });
    tokio::task::spawn_blocking(move || first.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("initial status is forwarded");
    worker.with_session(|live| live.lock()).await.unwrap();
    let (result, bytes) = tokio::time::timeout(Duration::from_secs(5), host)
        .await
        .expect("the lock is pushed and a closed port ends the host")
        .unwrap();
    assert!(result.is_ok(), "a closed port is a normal end: {result:?}");
    let mut frames = std::io::Cursor::new(bytes);
    let mut read = || {
        let mut length = [0u8; 4];
        std::io::Read::read_exact(&mut frames, &mut length).unwrap();
        let mut frame = vec![0u8; u32::from_ne_bytes(length) as usize];
        std::io::Read::read_exact(&mut frames, &mut frame).unwrap();
        serde_json::from_slice::<serde_json::Value>(&frame).unwrap()
    };
    let (unlocked, locked) = (read(), read());
    for frame in [&unlocked, &locked] {
        assert_eq!(frame["id"], 7);
        assert_eq!(frame["success"], true);
    }
    assert_eq!(unlocked["data"]["locked"], false);
    assert!(unlocked["sessionId"].is_string());
    assert_eq!(locked["data"]["locked"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_subscriptions_are_bounded_and_refused_ones_report_a_failure() {
    let state = test_connection_state();
    let worker = test_worker(VaultSession::Locked, &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker).await;
    tokio::task::spawn_blocking(move || {
        let mut held = Vec::new();
        for _ in 0..MAX_STATUS_SUBSCRIBERS {
            let mut events = client.status_events().unwrap();
            events.recv().unwrap();
            held.push(events);
        }
        let mut refused = client.status_events().unwrap();
        assert!(
            refused
                .recv()
                .unwrap_err()
                .contains("Too many status subscribers")
        );
        // Ordinary requests still have connection slots.
        assert!(client.request_response(ServerCommand::Status).is_ok());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_failed_unlocks_are_slowed_for_every_client() {
    init_test_data_dir();
    let state = test_connection_state();
    let worker = test_worker(VaultSession::Locked, &state);
    let attempt = || {
        RequestEnvelope::new(ServerCommand::Unlock(crate::types::UnlockInfo {
            key: PasswordType::Password("synthetic-wrong-password".into()),
            timeout: 0,
            vault_file: Some("00000000000000000000000000000000.enc".into()),
        }))
    };
    for _ in 0..6 {
        let response = request_over_tcp(&state, worker.clone(), attempt()).await;
        assert_ne!(response.code, ResponseCode::Success as i32);
        assert!(!response.error_message().contains("Too many"));
    }
    let refused = request_over_tcp(&state, worker.clone(), attempt()).await;
    assert!(
        refused
            .error_message()
            .contains("Too many incorrect attempts"),
        "{}",
        refused.error_message()
    );
    state.unlock_throttle.lock().unwrap().succeeded();
    let allowed = request_over_tcp(&state, worker, attempt()).await;
    assert!(!allowed.error_message().contains("Too many"));
}

/// Sends `command` bound to the worker's current unlock session, as the
/// desktop app and native host do.
async fn in_session(
    state: ConnectionState,
    worker: VaultWorker,
    command: ServerCommand,
) -> RpcResponse {
    let mut envelope = RequestEnvelope::new(command);
    envelope.expected_session = worker.session_id();
    request_over_tcp(&state, worker, envelope).await
}

#[tokio::test(flavor = "multi_thread")]
async fn passkey_proof_waits_for_a_desktop_confirmation_with_the_pin() {
    let _file = crate::vault::passkey_pin::TEST_FILE.lock().await;
    init_test_data_dir();
    let state = test_connection_state();
    // A key-file session: no master password to check.
    let key_file = VaultSession::unlock(
        Vault::memory(),
        crate::encryption::synthetic_session(43, false),
    );
    let worker = test_worker(key_file, &state);
    let origin = "https://login.example.com".to_string();
    let send = |command: ServerCommand| in_session(state.clone(), worker.clone(), command);
    let status = || async {
        match send(ServerCommand::Status).await.payload {
            ResponsePayload::Status(status) => status,
            other => panic!("expected status, got {other:?}"),
        }
    };
    assert!(!status().await.passkey_verification);
    let refused = send(ServerCommand::PasskeyVerification {
        origin: origin.clone(),
    })
    .await;
    assert!(
        refused
            .error_message()
            .contains("no master password or passkey PIN")
    );

    let short = send(ServerCommand::SetPasskeyPin(Some("123".into()))).await;
    assert_ne!(short.code, ResponseCode::Success as i32);
    let set = send(ServerCommand::SetPasskeyPin(Some("135790".into()))).await;
    assert_eq!(
        set.code,
        ResponseCode::Success as i32,
        "{}",
        set.error_message()
    );
    let current = status().await;
    assert!(current.passkey_pin && current.passkey_verification);

    let waiting = tokio::spawn(send(ServerCommand::PasskeyVerification {
        origin: origin.clone(),
    }));
    let request = loop {
        if let Some(request) = status().await.passkey_requests.into_iter().next() {
            break request;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(request.site, origin);
    let wrong = send(ServerCommand::PasskeyDecision {
        id: request.id.clone(),
        secret: Some("000000".into()),
    })
    .await;
    assert!(wrong.error_message().contains("incorrect"));
    let confirmed = send(ServerCommand::PasskeyDecision {
        id: request.id.clone(),
        secret: Some("135790".into()),
    })
    .await;
    assert_eq!(
        confirmed.code,
        ResponseCode::Success as i32,
        "{}",
        confirmed.error_message()
    );
    let token = payload!(waiting.await.unwrap().payload, Message);
    assert!(status().await.passkey_requests.is_empty());

    let registration = |user: &[u8]| {
        serde_json::json!({"rp":{"id":"example.com","name":"Example"},
            "user":{"id":crate::passkey::encode(user),"name":"alice","displayName":"Alice"},
            "challenge":crate::passkey::encode([5;32]),
            "pubKeyCredParams":[{"type":"public-key","alg":-7}],
            "authenticatorSelection":{"userVerification":"required"}})
        .to_string()
    };
    let create =
        |user: &'static [u8], verification: Option<String>| ServerCommand::BrowserPasskeyCreate {
            origin: origin.clone(),
            request: registration(user),
            verification,
            verified: false,
        };
    let forged = send(create(b"user-1", Some("f".repeat(64)))).await;
    assert!(forged.error_message().contains("expired"));
    let created = send(create(b"user-1", Some(token.clone()))).await;
    let ResponsePayload::PasskeyCredential(credential) = created.payload else {
        panic!("expected a credential: {}", created.error_message());
    };
    let credential: serde_json::Value = serde_json::from_str(&credential).unwrap();
    let data = crate::passkey::decode(
        credential["response"]["authenticatorData"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(data[32] & 0x04, 0x04, "user verified");
    let reused = send(create(b"user-2", Some(token))).await;
    assert!(
        reused.error_message().contains("expired"),
        "tokens work once"
    );
    let removed = send(ServerCommand::SetPasskeyPin(None)).await;
    assert_eq!(removed.code, ResponseCode::Success as i32);
    assert!(!status().await.passkey_verification);
}

#[tokio::test(flavor = "multi_thread")]
async fn locking_ends_a_waiting_passkey_confirmation() {
    init_test_data_dir();
    let state = test_connection_state();
    let worker = test_worker(session(Vault::memory()), &state);
    let waiting = tokio::spawn(in_session(
        state.clone(),
        worker.clone(),
        ServerCommand::PasskeyVerification {
            origin: "https://login.example.com".into(),
        },
    ));
    let session = worker.session_id();
    while state
        .passkey_approvals
        .list_for(session.as_deref())
        .is_empty()
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    worker.lock().await;
    let ended = tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("locking ends the wait")
        .unwrap();
    assert!(
        ended.error_message().contains("locked"),
        "{}",
        ended.error_message()
    );
    assert!(
        state
            .passkey_approvals
            .list_for(session.as_deref())
            .is_empty()
    );
}

#[tokio::test]
async fn reads_preserve_incremental_list_changes_without_replaying_mutation_deltas() {
    let state = test_connection_state();
    let vault = Vault::from_entries(
        vec![VaultEntry {
            id: 1,
            name: "Synthetic".into(),
            password: "Synthetic".into(),
            ..Default::default()
        }],
        None,
    );
    let worker = test_worker(session(vault), &state);
    let page = execute(
        &worker,
        &state,
        ServerCommand::List(SearchFilter {
            list: ListOptions {
                limit: Some(50),
                cache_results: true,
                ..Default::default()
            },
            ..Default::default()
        }),
    )
    .await
    .reply
    .unwrap();
    let ResponsePayload::ItemPage(page) = page.payload else {
        panic!("expected list")
    };
    let response = execute(
        &worker,
        &state,
        ServerCommand::Bulk {
            ids: vec![1],
            base_revision: page.revision,
            action: BulkAction::AddTags {
                tags: vec!["Synthetic".into()],
            },
        },
    )
    .await
    .reply
    .unwrap();
    assert_eq!(response.code, ResponseCode::Success as i32);
    assert!(response.changes.is_some());
    let response = execute(
        &worker,
        &state,
        ServerCommand::ManagementItem {
            id: 1,
            reveal: false,
        },
    )
    .await
    .reply
    .unwrap();
    assert!(
        response.changes.is_none(),
        "reads must not replay the previous mutation"
    );
    // Status is answered from published state, never by the worker.
    let status = execute(&worker, &state, ServerCommand::Status)
        .await
        .reply
        .unwrap();
    assert_eq!(status.code, ResponseCode::Failure as i32);
    assert!(status.changes.is_none());
    let response = execute(
        &worker,
        &state,
        ServerCommand::RefreshList {
            cursor: page.cursor.unwrap(),
            loaded: 50,
        },
    )
    .await
    .reply
    .unwrap();
    let ResponsePayload::ListRefresh(Some(delta)) = response.payload else {
        panic!("expected list delta")
    };
    assert_eq!(delta.revision, page.revision + 1);
    assert_eq!(delta.items.len(), 1);
    assert_eq!(delta.items[0].tags, ["Synthetic"]);
}

#[tokio::test]
async fn selection_command_is_read_only_and_reports_only_active_ids() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let request = RequestEnvelope::new(ServerCommand::Selection { ids: vec![1, 999] });
    assert!(request.operation_id.is_none());
    let response = worker.execute(state, request).await.reply.unwrap();
    assert_eq!(response.code, ResponseCode::Success as i32);
    assert!(response.changes.is_none());
    let selection = payload!(response.payload, Selection);
    assert_eq!(selection.ids, [1]);
    assert_eq!(selection.revision, 0);
    let response = dispatch(
        sample_vault(),
        ServerCommand::Selection { ids: vec![1] },
        true,
    )
    .await;
    assert_ne!(response.code, ResponseCode::Success as i32);
}

#[tokio::test(flavor = "multi_thread")]
async fn create_and_open_matches_creating_then_unlocking() {
    init_test_data_dir();
    let state = test_connection_state();
    let worker = test_worker(VaultSession::Locked, &state);
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("created.key").display().to_string();
    let created = request_over_tcp(
        &state,
        worker.clone(),
        RequestEnvelope::new(ServerCommand::CreateAndOpen {
            key: PasswordType::Key(key.clone()),
            timeout: 120,
        }),
    )
    .await;
    assert_eq!(created.code, ResponseCode::Success as i32);
    let outcome = payload!(created.payload, CreatedVault);
    assert_eq!(outcome.open_error, None);
    assert!(outcome.session_id.is_some());
    assert_eq!(outcome.session_id, worker.session_id());
    assert_eq!(state.inactivity_timeout.load(Ordering::Acquire), 120);
    assert!(data_dir().join(&outcome.vault_file).is_file());
    // Reference path: the same file and key open through a separate unlock.
    worker.lock().await;
    let unlocked = request_over_tcp(
        &state,
        worker.clone(),
        RequestEnvelope::new(ServerCommand::Unlock(crate::types::UnlockInfo {
            key: PasswordType::Key(key),
            timeout: 0,
            vault_file: Some(outcome.vault_file),
        })),
    )
    .await;
    assert_eq!(
        unlocked.code,
        ResponseCode::Success as i32,
        "{}",
        unlocked.error_message()
    );
    assert!(worker.session_id().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_commands_reverify_the_person_and_rotate_the_data_key() {
    use crate::types::StorageCommand;
    init_test_data_dir();
    let state = test_connection_state();
    let worker = test_worker(VaultSession::Locked, &state);
    let directory = tempfile::tempdir().unwrap();
    let key = directory.path().join("storage.key").display().to_string();
    let other = directory.path().join("other.key").display().to_string();
    crate::encryption::try_keyfile_master_key(&other, true).unwrap();
    let created = request_over_tcp(
        &state,
        worker.clone(),
        RequestEnvelope::new(ServerCommand::CreateAndOpen {
            key: PasswordType::Key(key.clone()),
            timeout: 0,
        }),
    )
    .await;
    let created = payload!(created.payload, CreatedVault);
    let send = |command: StorageCommand| {
        in_session(
            state.clone(),
            worker.clone(),
            ServerCommand::Storage(command),
        )
    };
    let status = || async {
        match send(StorageCommand::Status).await.payload {
            ResponsePayload::Storage(status) => status,
            other => panic!("expected storage status, got {other:?}"),
        }
    };
    // Every new vault is transaction storage.
    let before = status().await;
    assert_eq!(before.vault_file, created.vault_file);
    assert_eq!(before.frames, 0);
    assert!(before.footprint_bytes > 0);

    // Saves append frames; compaction folds them into a checkpoint.
    let added = in_session(
        state.clone(),
        worker.clone(),
        ServerCommand::Add {
            entry: crate::types::TypedEntry {
                entry: crate::types::PasswordEntry {
                    name: "Stored".into(),
                    username: None,
                    password: "synthetic-secret".into(),
                    url: None,
                    notes: None,
                    copy: false,
                },
                kind: crate::types::ItemKind::Login,
                additional_urls: Vec::new(),
                custom_fields: Vec::new(),
                tags: Vec::new(),
                favorite: false,
            },
            copy_timeout: 0,
            check_strength: false,
        },
    )
    .await;
    assert_eq!(added.code, ResponseCode::Success as i32);
    assert_eq!(status().await.frames, 1);
    let compacted = send(StorageCommand::Compact).await;
    assert_eq!(compacted.code, ResponseCode::Success as i32);
    assert_eq!(status().await.frames, 0);

    // Rotation re-verifies the person: wrong credentials change nothing.
    for wrong in [
        PasswordType::Key(other.clone()),
        PasswordType::Password("synthetic-wrong".into()),
    ] {
        let refused = send(StorageCommand::RotateKey { key: wrong }).await;
        assert_ne!(refused.code, ResponseCode::Success as i32);
        assert!(refused.error_message().contains("does not open"));
    }
    state.unlock_throttle.lock().unwrap().succeeded();
    let rotated = send(StorageCommand::RotateKey {
        key: PasswordType::Key(key.clone()),
    })
    .await;
    assert_eq!(
        rotated.code,
        ResponseCode::Success as i32,
        "{}",
        rotated.error_message()
    );
    assert_eq!(status().await.vault_file, created.vault_file);

    // The rotated vault opens again with the same key and keeps its item.
    worker.lock().await;
    let locked = send(StorageCommand::Status).await;
    assert!(locked.error_message().contains("locked"));
    let unlocked = request_over_tcp(
        &state,
        worker.clone(),
        RequestEnvelope::new(ServerCommand::Unlock(crate::types::UnlockInfo {
            key: PasswordType::Key(key),
            timeout: 0,
            vault_file: Some(created.vault_file),
        })),
    )
    .await;
    assert_eq!(unlocked.code, ResponseCode::Success as i32);
    assert_eq!(status().await.frames, 0);
}

/// A hand-driven persistent channel, to send records a correct client never would.
struct RawChannel {
    stream: TcpStream,
    keys: crate::protocol::TransportKeys,
    received: u64,
}

impl RawChannel {
    async fn open(port: u16, token: &str) -> (Self, crate::protocol::channel::ChannelFrame) {
        let mut stream = TcpStream::connect(server_addr(port)).await.unwrap();
        stream.write_all(SECURE_PREFACE).await.unwrap();
        let mut hello = [0; SECURE_HELLO_LEN];
        stream.read_exact(&mut hello).await.unwrap();
        let keys = verify_server_hello(token, &hello).unwrap();
        let open =
            rmp_serde::to_vec_named(&RequestEnvelope::new(ServerCommand::OpenChannel)).unwrap();
        stream
            .write_all(&encrypt_record(&keys.request, &open).unwrap())
            .await
            .unwrap();
        let mut channel = Self {
            stream,
            keys,
            received: 0,
        };
        let opened = channel.recv().await;
        (channel, opened)
    }

    fn record(&self, sequence: u64, request: &RequestEnvelope) -> Vec<u8> {
        use crate::protocol::channel::{Direction, channel_record_key};
        let key = channel_record_key(&self.keys.request, Direction::Request, sequence);
        encrypt_record(&key, &rmp_serde::to_vec_named(request).unwrap()).unwrap()
    }

    async fn send(&mut self, record: &[u8]) {
        self.stream.write_all(record).await.unwrap();
    }

    async fn recv(&mut self) -> crate::protocol::channel::ChannelFrame {
        use crate::protocol::channel::{Direction, channel_record_key, decode_channel_frame};
        let mut header = [0; SECURE_RECORD_HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(10), self.stream.read_exact(&mut header))
            .await
            .expect("a channel record")
            .unwrap();
        let length = u32::from_be_bytes(header[24..].try_into().unwrap()) as usize;
        let mut body = vec![0; length];
        self.stream.read_exact(&mut body).await.unwrap();
        let key = channel_record_key(&self.keys.response, Direction::Response, self.received);
        self.received += 1;
        decode_channel_frame(&decrypt_record(&key, &header[..24], &body).unwrap()).unwrap()
    }

    async fn closed(&mut self) -> crate::protocol::channel::ChannelClosed {
        match self.recv().await {
            crate::protocol::channel::ChannelFrame::Closed(closed) => closed,
            other => panic!("expected the channel to close, got {other:?}"),
        }
    }

    async fn response(&mut self) -> RpcResponse {
        match self.recv().await {
            crate::protocol::channel::ChannelFrame::Response(response) => *response,
            other => panic!("expected a response, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn channel_records_are_bound_to_their_position_so_replays_and_reordering_close_it() {
    use crate::protocol::channel::ChannelFrame;
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker).await;

    let (mut channel, opened) = RawChannel::open(client.port, &state.token).await;
    assert!(matches!(opened, ChannelFrame::Opened(_)));
    let status = RequestEnvelope::new(ServerCommand::Status);
    let first = channel.record(0, &status);
    channel.send(&first).await;
    let reply = channel.response().await;
    assert_eq!(
        reply.request_id.as_deref(),
        Some(status.request_id.as_str())
    );
    // The identical record again: a replay at position 1 does not authenticate.
    channel.send(&first).await;
    let closed = channel.closed().await;
    assert_eq!(closed.accepted, 1);
    assert!(
        closed.reason.contains("unauthenticated"),
        "{}",
        closed.reason
    );

    // Reordered: record 1 sent first.
    let (mut channel, _) = RawChannel::open(client.port, &state.token).await;
    let second = channel.record(1, &RequestEnvelope::new(ServerCommand::Status));
    channel.send(&second).await;
    let closed = channel.closed().await;
    assert_eq!(closed.accepted, 0, "nothing was executed");

    // A record encrypted with the connection key itself (the opening record's
    // key) is not a channel record either.
    let (mut channel, _) = RawChannel::open(client.port, &state.token).await;
    let plain_key = encrypt_record(
        &channel.keys.request,
        &rmp_serde::to_vec_named(&RequestEnvelope::new(ServerCommand::Status)).unwrap(),
    )
    .unwrap();
    channel.send(&plain_key).await;
    assert_eq!(channel.closed().await.accepted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn channels_refuse_session_commands_and_bound_requests_in_flight() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker.clone()).await;
    let (mut channel, _) = RawChannel::open(client.port, &state.token).await;

    let lock = RequestEnvelope::new(ServerCommand::Lock(true));
    channel.send(&channel.record(0, &lock)).await;
    let refused = channel.response().await;
    assert_eq!(refused.code, ResponseCode::Failure as i32);
    assert!(response_text(&refused).contains("its own connection"));
    assert!(worker.session_id().is_some(), "the lock never ran");

    // Hold the vault owner so requests stay in flight.
    let (release, holder) = hold_worker(&worker).await;
    let mut records = Vec::new();
    for sequence in 1..=crate::protocol::channel::MAX_CHANNEL_IN_FLIGHT as u64 + 1 {
        let request = RequestEnvelope::new(ServerCommand::List(SearchFilter::default()));
        records.push(request.request_id.clone());
        channel.send(&channel.record(sequence, &request)).await;
    }
    let busy = channel.response().await;
    assert_eq!(
        busy.request_id.as_ref(),
        records.last(),
        "the extra request is refused first"
    );
    assert!(response_text(&busy).contains("busy"));
    release.send(()).unwrap();
    holder.await.unwrap();
    for _ in 0..crate::protocol::channel::MAX_CHANNEL_IN_FLIGHT {
        assert_eq!(channel.response().await.code, 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_closes_open_channels_and_drops_replies_still_in_flight() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker.clone()).await;
    let (mut channel, _) = RawChannel::open(client.port, &state.token).await;
    let list = RequestEnvelope::new(ServerCommand::List(SearchFilter::default()));
    channel.send(&channel.record(0, &list)).await;
    assert_eq!(channel.response().await.code, 0);

    // A request queued behind the lock: accepted, but its reply never arrives.
    let (release, holder) = hold_worker(&worker).await;
    let queued = RequestEnvelope::new(ServerCommand::GetSecret(Target::Id(1)));
    channel.send(&channel.record(1, &queued)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while worker.pending_jobs(false) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the secret request was accepted and queued");
    let locking = worker.lock();
    tokio::pin!(locking);
    // Poll the lock through its send before releasing the held owner. Merely
    // spawning it could let the secret job run before the lock was queued.
    std::future::poll_fn(|context| {
        assert!(std::future::Future::poll(locking.as_mut(), context).is_pending());
        if worker.pending_jobs(true) > 0 {
            std::task::Poll::Ready(())
        } else {
            // A cooperative scheduling yield can precede the channel send.
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
    release.send(()).unwrap();
    holder.await.unwrap();
    assert_eq!(
        locking.await.reply.unwrap().code,
        ResponseCode::Success as i32
    );
    let closed = channel.closed().await;
    assert_eq!(closed.accepted, 2, "both requests were accepted");
    assert!(closed.reason.contains("locked"), "{}", closed.reason);

    // A channel opened while locked closes when any vault is unlocked.
    let (mut locked, _) = RawChannel::open(client.port, &state.token).await;
    worker
        .with_session(|live| *live = session(sample_vault()))
        .await
        .unwrap();
    assert_eq!(locked.closed().await.accepted, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_channels_close_and_the_channel_limit_falls_back_to_one_shot() {
    let mut state = test_connection_state();
    state.channel_idle = Duration::from_millis(200);
    let worker = test_worker(VaultSession::Locked, &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker).await;
    let (mut idle, _) = RawChannel::open(client.port, &state.token).await;
    let closed = idle.closed().await;
    assert_eq!(closed.accepted, 0);
    assert!(closed.reason.contains("idle"));

    drop(idle);
    let state = test_connection_state();
    let (client, _root, _accepted) =
        serve_authenticated_clients(&state, test_worker(VaultSession::Locked, &state)).await;
    let mut held = Vec::new();
    for _ in 0..crate::protocol::channel::MAX_CHANNELS {
        let (channel, opened) = RawChannel::open(client.port, &state.token).await;
        assert!(matches!(
            opened,
            crate::protocol::channel::ChannelFrame::Opened(_)
        ));
        held.push(channel);
    }
    let (_, refused) = RawChannel::open(client.port, &state.token).await;
    assert!(matches!(
        refused,
        crate::protocol::channel::ChannelFrame::Closed(ref closed)
            if closed.accepted == 0 && closed.reason.contains("Too many")
    ));
    // A persistent client is refused a channel and sends one-shot requests.
    let persistent = client.persistent();
    tokio::task::spawn_blocking(move || {
        for _ in 0..3 {
            let reply = persistent.request_response(ServerCommand::Status).unwrap();
            assert_eq!(reply.code, 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_clients_share_one_channel_and_reconnect_after_a_lock() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (client, _root, mut accepted) = serve_authenticated_clients(&state, worker.clone()).await;
    let client = client.persistent();
    let threads = client.clone();
    let session_id = worker.session_id();
    tokio::task::spawn_blocking(move || {
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..10 {
                        let reply = threads
                            .request_response(ServerCommand::List(SearchFilter::default()))
                            .unwrap();
                        assert_eq!(reply.code, 0);
                        assert_eq!(reply.session_id, session_id);
                    }
                });
            }
        });
    })
    .await
    .unwrap();
    let channel = accepted.recv().await.unwrap();
    assert!(
        accepted.try_recv().is_err(),
        "40 requests used one connection"
    );

    // Lock on its own connection: the channel closes, and the next request
    // opens a new one bound to the locked state.
    let locker = client.clone();
    tokio::task::spawn_blocking(move || locker.request(ServerCommand::Lock(true)).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), channel)
        .await
        .expect("a lock closes the channel")
        .unwrap();
    let after = client.clone();
    let reply = tokio::task::spawn_blocking(move || {
        after.request_response(ServerCommand::List(SearchFilter::default()))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(reply.code, ResponseCode::Failure as i32);
    assert!(response_text(&reply).contains("locked"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn persistent_clients_reconnect_to_a_restarted_server_with_its_new_token() {
    let state = test_connection_state();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let root = tempfile::tempdir().unwrap();
    let mut client = crate::client::AuthenticatedClient::new(port).persistent();
    client.token_path = root.path().join("token");
    std::fs::write(&client.token_path, state.token.as_str()).unwrap();

    let serve = |listener: TcpListener, state: ConnectionState| {
        let worker = test_worker(VaultSession::Locked, &state);
        tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                connections.spawn(handle_connection(stream, state.clone(), worker.clone()));
            }
        })
    };
    let first = serve(listener, state.clone());
    let asking = client.clone();
    let ask = move || {
        asking
            .request_response(ServerCommand::Status)
            .map(|r| r.code)
    };
    let ask_again = ask.clone();
    assert_eq!(tokio::task::spawn_blocking(ask).await.unwrap().unwrap(), 0);

    // The server process ends: its listener and every connection close.
    first.abort();
    let _ = first.await;
    let mut restarted = test_connection_state();
    restarted.token = Zeroizing::new("cd".repeat(32));
    std::fs::write(&client.token_path, restarted.token.as_str()).unwrap();
    let listener = TcpListener::bind(server_addr(port)).await.unwrap();
    let _second = serve(listener, restarted);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        tokio::task::spawn_blocking(ask_again)
            .await
            .unwrap()
            .unwrap(),
        0,
        "the next request reconnects and authenticates the new server"
    );
}

/// While the process-wide key-derivation budget is saturated, no credential
/// is checked: rotation, a password-encrypted backup, passkey confirmation
/// and unlock report the retryable `Busy` code (never a session or item
/// conflict), and none of them counts as a failed attempt in the throttle
/// that slows wrong passwords for every client.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_saturated_derivation_budget_is_retryable_and_never_a_failed_attempt() {
    use crate::types::StorageCommand;
    let _file = crate::vault::passkey_pin::TEST_FILE.lock().await;
    init_test_data_dir();
    let state = test_connection_state();
    // A password vault: its key block names the Argon2id profile, so every
    // confirmation goes through the derivation budget.
    let filename = format!("{}.enc", hex::encode(rand::random::<[u8; 16]>()));
    let mut vault = Vault::from_entries(Vec::new(), None);
    vault.install_test_fixture(&filename);
    let worker = test_worker(session(vault), &state);
    let send = |command: ServerCommand| in_session(state.clone(), worker.clone(), command);
    // The free failures are used up: one more counted failure would slow
    // every client.
    {
        let mut throttle = state.unlock_throttle.lock().unwrap();
        for _ in 0..5 {
            throttle.failed(std::time::Instant::now());
        }
    }
    let throttle = || format!("{:?}", state.unlock_throttle.lock().unwrap());
    let before = throttle();
    let busy = |response: &RpcResponse| {
        assert_eq!(
            response.code,
            ResponseCode::Busy as i32,
            "{}",
            response.error_message()
        );
        assert!(
            response.error_message().contains("try again shortly"),
            "{}",
            response.error_message()
        );
    };

    let origin = "https://login.example.com".to_string();
    let waiting = tokio::spawn(send(ServerCommand::PasskeyVerification {
        origin: origin.clone(),
    }));
    let request = loop {
        match send(ServerCommand::Status).await.payload {
            ResponsePayload::Status(status) => {
                if let Some(request) = status.passkey_requests.into_iter().next() {
                    break request;
                }
            }
            other => panic!("expected status, got {other:?}"),
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let saturated = pm_core::fixtures::saturate_for_tests();
    busy(
        &send(ServerCommand::Storage(StorageCommand::RotateKey {
            key: PasswordType::Password("synthetic-rotation-password".into()),
        }))
        .await,
    );
    let backups = tempfile::tempdir().unwrap();
    let backup = backups.path().join("vault.pmbackup");
    busy(
        &send(ServerCommand::Backup(crate::types::BackupRequest {
            path: backup.to_string_lossy().into_owned(),
            key_pass: PasswordType::Password("Synthetic-Backup-Password-9274!".into()),
            force: false,
        }))
        .await,
    );
    assert!(!backup.exists(), "nothing was written");
    busy(
        &send(ServerCommand::PasskeyDecision {
            id: request.id.clone(),
            secret: Some("synthetic-master-password".into()),
        })
        .await,
    );
    let refused = send(ServerCommand::PasskeyDecision {
        id: request.id.clone(),
        secret: None,
    })
    .await;
    assert_eq!(
        refused.code,
        ResponseCode::Success as i32,
        "the request was still waiting: {}",
        refused.error_message()
    );
    assert_ne!(waiting.await.unwrap().code, ResponseCode::Success as i32);
    worker.lock().await;
    busy(
        &request_over_tcp(
            &state,
            worker.clone(),
            RequestEnvelope::new(ServerCommand::Unlock(crate::types::UnlockInfo {
                key: PasswordType::Password("synthetic-unlock-password".into()),
                timeout: 0,
                vault_file: Some(filename.clone()),
            })),
        )
        .await,
    );
    drop(saturated);
    assert_eq!(throttle(), before, "no attempt was recorded");
    assert_eq!(
        state
            .unlock_throttle
            .lock()
            .unwrap()
            .wait(std::time::Instant::now()),
        None
    );
    let data = crate::file::data_dir();
    std::fs::remove_file(data.join(&filename)).unwrap();
    std::fs::remove_dir_all(data.join(format!("{filename}.storage"))).unwrap();
    let _ = std::fs::remove_file(data.join(filename.replace(".enc", ".snapshot")));
}
