use super::*;
use crate::file::init_test_data_dir;
use crate::protocol::{
    HELLO_LEN, OperationState, PROTOCOL_VERSION, decode_responses, hello_version, request_frame,
};
use crate::vault::{Vault, VaultCredentials, VaultEntry};
use tokio::net::TcpListener;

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

const REQUEST_KIB: u32 = admission::REQUEST_MEMORY_KIB;
const RESERVED_KIB: u32 = admission::RESERVED_KIB;

/// Both ends of an in-memory connection, standing in for an accepted
/// endpoint connection: everything after `accept` is the same code.
fn pair() -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    tokio::io::duplex(1 << 20)
}
/// A fresh endpoint address: a socket in a private temporary directory, or
/// (Windows) a pipe name no other test uses.
fn test_endpoint(root: &std::path::Path) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        // The listener makes this directory private.
        root.join("run").join("pm.sock")
    }
    #[cfg(windows)]
    {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let _ = root;
        std::path::PathBuf::from(format!(
            r"\\.\pipe\pm-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }
}
fn test_connection_state() -> ConnectionState {
    let (requests, _) = mpsc::channel(1);
    ConnectionState {
        instance_lock: None,
        stop: Stopper {
            requests,
            endpoint: None,
            close_within: ENDPOINT_CLOSE_TIMEOUT,
        },
        inactivity_timeout: Arc::new(AtomicU64::new(0)),
        stopping: Arc::new(AtomicBool::new(false)),
        background_error: Arc::new(Mutex::new(None)),
        system_lock: None,
        password_history_limit: 10,
        trash_retention_days: 0,
        status_subscribers: Arc::new(Semaphore::new(MAX_STATUS_SUBSCRIBERS)),
        budgets: Arc::default(),
        memory: Arc::default(),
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
/// Open like a client, send one request and read its reply.
async fn send(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    request: RequestEnvelope,
) -> RpcResponse {
    stream.write_all(PREFACE).await.unwrap();
    let mut greeting = [0; HELLO_LEN];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(hello_version(&greeting), Some(PROTOCOL_VERSION));
    stream
        .write_all(&request_frame(&request).unwrap())
        .await
        .unwrap();
    read_reply(stream).await
}
/// The single reply frame a one-shot connection ends with.
async fn read_reply(stream: &mut (impl AsyncRead + Unpin)) -> RpcResponse {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    let (header, body) = bytes.split_at(FRAME_HEADER_LEN);
    assert_eq!(frame_length(header.try_into().unwrap()), body.len());
    decode_responses(body).unwrap()
}
/// Serves one connection on `worker` and returns its response.
async fn request_over_connection(
    state: &ConnectionState,
    worker: VaultWorker,
    request: RequestEnvelope,
) -> RpcResponse {
    let (mut client, server) = pair();
    let task = tokio::spawn(handle_connection(server, state.clone(), worker, false));
    let response = send(&mut client, request).await;
    task.await.unwrap();
    response
}
/// Accepts connections on a private endpoint like the server loop and
/// returns a client for it, the endpoint's directory, and each accepted
/// connection's task.
async fn serve_authenticated_clients(
    state: &ConnectionState,
    worker: VaultWorker,
) -> (
    crate::client::AuthenticatedClient,
    tempfile::TempDir,
    mpsc::UnboundedReceiver<tokio::task::JoinHandle<()>>,
) {
    let root = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(root.path());
    let mut listener = listener::Listener::bind(&endpoint).unwrap();
    let (accepted_tx, accepted) = mpsc::unbounded_channel();
    let accept_state = state.clone();
    tokio::spawn(async move {
        while let Ok(stream) = listener.accept().await {
            let task = tokio::spawn(handle_connection(
                stream.expect("tests connect as this user"),
                accept_state.clone(),
                worker.clone(),
                false,
            ));
            let _ = accepted_tx.send(task);
        }
    });
    (
        crate::client::AuthenticatedClient::at(endpoint),
        root,
        accepted,
    )
}
/// Execute an ordinary command directly on the owner; reviewed envelopes stay
/// explicit at their call sites, and transport tests use `request_over_connection`.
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
    request_over_connection(&state, worker, request).await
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
async fn shutdown_rejects_already_open_connections() {
    let mut state = test_connection_state();
    let (kill_tx, mut kill_rx) = mpsc::channel(1);
    state.stop.requests = kill_tx;
    let worker = test_worker(VaultSession::Locked, &state);
    let (mut delayed, server) = pair();
    let task = tokio::spawn(handle_connection(
        server,
        state.clone(),
        worker.clone(),
        false,
    ));
    delayed.write_all(PREFACE).await.unwrap();
    let mut greeting = [0; HELLO_LEN];
    delayed.read_exact(&mut greeting).await.unwrap();
    let result = execute(&worker, &state, ServerCommand::Kill).await;
    assert!(matches!(result.effect, CommandEffect::StopServer));
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("must-not-create.key");
    let request = RequestEnvelope::new(ServerCommand::New(PasswordType::Key(
        key_path.display().to_string(),
    )));
    delayed
        .write_all(&request_frame(&request).unwrap())
        .await
        .unwrap();
    assert_eq!(
        read_reply(&mut delayed).await.code,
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
            site_logins("https://example.com"),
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
            site_logins("https://example.com"),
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
    let response = request_over_connection(&state, worker, request).await;
    assert_eq!(response.request_id, Some(id));
    let status = payload!(response.payload, Status);
    assert!(status.locked);
    assert_eq!(status.warning.as_deref(), Some("cleanup warning"));
    let (mut client, mut server) = pair();
    deliver_responses(
        Some(RpcResponse::message(
            ResponseCode::NotFound,
            "wording without classification keywords",
        )),
        &mut server,
        &state.memory.replies,
        false,
    )
    .await
    .unwrap();
    server.shutdown().await.unwrap();
    assert_eq!(
        read_reply(&mut client).await.code,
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

#[tokio::test]
async fn connections_decode_complete_and_fragmented_requests() {
    for fragmented in [false, true] {
        let (mut client, mut server) = pair();
        let task = tokio::spawn(async move {
            let budget = admission::Budget::new(REQUEST_KIB, RESERVED_KIB);
            read_first(&mut server, &budget).await
        });
        if fragmented {
            // A valid but incomplete preface must remain pending, not be rejected.
            client.write_all(&PREFACE[..1]).await.unwrap();
            let mut byte = [0u8; 1];
            assert!(
                tokio::time::timeout(Duration::from_millis(20), client.read_exact(&mut byte))
                    .await
                    .is_err(),
                "incomplete preface was rejected"
            );
            for byte in &PREFACE[1..] {
                client.write_all(&[*byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        } else {
            client.write_all(PREFACE).await.unwrap();
        }
        let mut greeting = [0u8; HELLO_LEN];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(hello_version(&greeting), Some(PROTOCOL_VERSION));
        let request = request_frame(&RequestEnvelope::new(ServerCommand::Status)).unwrap();
        let chunk_size = if fragmented { 3 } else { request.len() };
        for chunk in request.chunks(chunk_size) {
            client.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        let parsed = task.await.unwrap();
        assert!(
            matches!(
                parsed,
                Some((
                    RequestEnvelope {
                        command: ServerCommand::Status,
                        ..
                    },
                    _
                ))
            ),
            "command was not decoded; fragmented={fragmented}"
        );
    }
}

#[tokio::test]
async fn connections_reject_other_programs_and_invalid_requests_before_work() {
    for (label, preface) in [
        ("previous protocol", b"PMS2".as_slice()),
        ("truncated", b"PMS".as_slice()),
        ("empty", b"".as_slice()),
    ] {
        let (mut client, mut server) = pair();
        client.write_all(preface).await.unwrap();
        client.shutdown().await.unwrap();
        let budget = admission::Budget::new(REQUEST_KIB, RESERVED_KIB);
        assert!(
            read_first(&mut server, &budget).await.is_none(),
            "{label} preface was accepted"
        );
        // Nothing, not even the greeting, goes back to such a client.
        drop(server);
        let mut answer = vec![];
        client.read_to_end(&mut answer).await.unwrap();
        assert!(answer.is_empty(), "{label} preface was answered");
    }

    for (label, length, memory_kib) in [
        ("oversized frame", MAX_REQUEST_FRAME + 1, REQUEST_KIB),
        (
            "more than the whole budget",
            MAX_REQUEST_FRAME,
            RESERVED_KIB + 1024,
        ),
    ] {
        let (mut client, mut server) = pair();
        let task = tokio::spawn(async move {
            let budget = admission::Budget::new(memory_kib, RESERVED_KIB);
            let before = budget.available_kib();
            let request = read_request(&mut server, &budget).await;
            assert_eq!(budget.available_kib(), before);
            request
        });
        client
            .write_all(&(length as u32).to_be_bytes())
            .await
            .unwrap();
        // Send no body: both limits must reject the header immediately.
        assert!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_err(),
            "{label} was accepted"
        );
    }

    let (mut client, mut server) = pair();
    let task = tokio::spawn(async move {
        let budget = admission::Budget::new(REQUEST_KIB, RESERVED_KIB);
        read_request(&mut server, &budget).await
    });
    let mut body = rmp_serde::to_vec_named(&RequestEnvelope::new(ServerCommand::Status)).unwrap();
    body.push(0);
    client
        .write_all(&(body.len() as u32).to_be_bytes())
        .await
        .unwrap();
    client.write_all(&body).await.unwrap();
    assert!(task.await.unwrap().is_err(), "trailing bytes were accepted");
}

#[cfg(unix)]
#[tokio::test]
async fn the_endpoint_is_private_and_removed_only_by_its_own_listener() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("runtime");
    let endpoint = directory.join("pm.sock");
    let listener = listener::Listener::bind(&endpoint).unwrap();
    let mode = |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&directory), 0o700);
    assert_eq!(mode(&endpoint), 0o600);
    // A later server replaces the stale socket; the first listener's drop
    // then leaves the new one in place.
    let replacement = listener::Listener::bind(&endpoint).unwrap();
    drop(listener);
    assert!(endpoint.exists());
    drop(replacement);
    assert!(!endpoint.exists());
    // Anything but a socket at the address is refused, not deleted.
    fs::write(&endpoint, b"not a socket").unwrap();
    assert!(listener::Listener::bind(&endpoint).is_err());
    assert!(endpoint.exists());
}

#[tokio::test]
async fn memory_budgets_keep_a_reserve_for_small_control_frames() {
    let short = Duration::from_millis(20);
    // 128 KiB general memory and a 128 KiB reserve.
    let budget = admission::Budget::new(256, 128).waiting(short);
    assert!(budget.admit(usize::MAX, true).await.is_none());
    assert!(
        budget.admit(129 * 1024, true).await.is_none(),
        "beyond general memory"
    );
    let bulk = budget.admit(128 * 1024, true).await.unwrap();
    assert_eq!(budget.available_kib(), (0, 128));
    // A large frame waits for general memory and never takes the reserve.
    assert!(
        budget
            .admit(admission::SMALL_FRAME + 1, true)
            .await
            .is_none()
    );
    assert_eq!(budget.available_kib(), (0, 128));
    // Neither does a small one that may not reserve (a non-control reply).
    assert!(budget.admit(1024, false).await.is_none());
    assert_eq!(budget.available_kib(), (0, 128));
    // A small one is admitted from the reserve at once; control work keeps it.
    let control = budget.admit(1024, true).await.unwrap();
    let control = budget.settle(control, true).await.unwrap();
    assert_eq!(control.kib(), 1);
    assert_eq!(budget.available_kib(), (0, 127));
    // Anything else must trade it for general memory, or give it back.
    let other = budget.admit(1024, true).await.unwrap();
    assert!(budget.settle(other, false).await.is_none());
    assert_eq!(budget.available_kib(), (0, 127));
    drop(control);
    // A waiter is admitted as soon as running work returns its memory.
    let budget = admission::Budget::new(256, 128).waiting(Duration::from_secs(5));
    let bulk_again = budget.admit(128 * 1024, true).await.unwrap();
    let (waited, ()) = tokio::join!(budget.admit(64 * 1024, true), async {
        tokio::time::sleep(short).await;
        drop(bulk_again);
    });
    assert_eq!(waited.unwrap().kib(), 64);
    drop(bulk);
    assert_eq!(budget.available_kib(), (128, 128));
}

#[test]
fn connection_slots_keep_a_few_for_control_requests() {
    let connections = admission::Connections::new(1, 1);
    let general = connections.try_slot().unwrap();
    assert!(!general.reserved);
    let reserved = connections.try_slot().unwrap();
    assert!(reserved.reserved);
    assert!(connections.try_slot().is_none());
    drop(general);
    assert!(!connections.try_slot().unwrap().reserved);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_memory_is_held_through_queueing_and_execution() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let general = || state.memory.requests.available_kib().0;
    let idle = general();
    // Hold the vault owner so the request waits in its queue.
    let (release, holder) = hold_worker(&worker).await;
    let (mut client, server) = pair();
    let task = tokio::spawn(handle_connection(
        server,
        state.clone(),
        worker.clone(),
        false,
    ));
    client.write_all(PREFACE).await.unwrap();
    let mut greeting = [0; HELLO_LEN];
    client.read_exact(&mut greeting).await.unwrap();
    let request = RequestEnvelope::new(ServerCommand::List(SearchFilter::default()));
    client
        .write_all(&request_frame(&request).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while worker.pending_jobs(false) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the request was queued");
    // Its body buffer is gone, but its memory is still accounted for.
    assert!(general() < idle, "queued request returned its memory");
    release.send(()).unwrap();
    holder.await.unwrap();
    let reply = read_reply(&mut client).await;
    assert_eq!(reply.code, ResponseCode::Success as i32);
    task.await.unwrap();
    assert_eq!(general(), idle);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_requests_are_admitted_while_bulk_work_holds_memory_and_connections() {
    let mut state = test_connection_state();
    state.memory = Arc::new(admission::Memory {
        requests: admission::Budget::new(REQUEST_KIB, RESERVED_KIB)
            .waiting(Duration::from_millis(50)),
        replies: admission::Budget::new(admission::REPLY_MEMORY_KIB, RESERVED_KIB),
    });
    let worker = test_worker(session(sample_vault()), &state);
    let bulk = state
        .memory
        .requests
        .admit(((REQUEST_KIB - RESERVED_KIB) * 1024) as usize, true)
        .await
        .unwrap();
    let list = || RequestEnvelope::new(ServerCommand::List(SearchFilter::default()));
    let refused = list();
    let refused_id = refused.request_id.clone();
    let busy = request_over_connection(&state, worker.clone(), refused).await;
    assert_eq!(busy.code, ResponseCode::Failure as i32);
    assert_eq!(busy.request_id, Some(refused_id));
    assert!(response_text(&busy).contains("busy"));
    let status = RequestEnvelope::new(ServerCommand::Status);
    let answered = request_over_connection(&state, worker.clone(), status).await;
    assert_eq!(answered.code, ResponseCode::Success as i32);
    drop(bulk);
    let listed = request_over_connection(&state, worker.clone(), list()).await;
    assert_eq!(listed.code, ResponseCode::Success as i32);

    // A connection on a reserved slot carries control requests only.
    for (request, allowed) in [
        (list(), false),
        (RequestEnvelope::new(ServerCommand::Lock(true)), true),
    ] {
        let (mut client, server) = pair();
        let task = tokio::spawn(handle_connection(
            server,
            state.clone(),
            worker.clone(),
            true,
        ));
        let reply = send(&mut client, request).await;
        task.await.unwrap();
        assert_eq!(
            reply.code == ResponseCode::Success as i32,
            allowed,
            "{reply:?}"
        );
    }
    assert!(worker.is_locked());
}

#[tokio::test]
async fn replies_wait_for_reply_memory_and_only_control_ones_use_the_reserve() {
    let budget = admission::Budget::new(256, 128).waiting(Duration::from_millis(50));
    let bulk = budget.admit(128 * 1024, true).await.unwrap();
    let small = RpcResponse::message(ResponseCode::Success, "small");
    let (mut client, mut server) = pair();
    deliver_responses(Some(small.clone()), &mut server, &budget, true)
        .await
        .unwrap();
    drop(server);
    assert_eq!(read_reply(&mut client).await.code, 0);
    // The reserve is for control work: any other reply waits, however small.
    let (_client, mut server) = pair();
    let error = deliver_responses(Some(small), &mut server, &budget, false)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::OutOfMemory);
    // A large reply waits for memory, and gives up without writing anything.
    let large = RpcResponse::message(ResponseCode::Success, "x".repeat(100 * 1024));
    let (mut client, mut server) = pair();
    let error = deliver_responses(Some(large.clone()), &mut server, &budget, true)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::OutOfMemory);
    drop(server);
    let mut written = vec![];
    client.read_to_end(&mut written).await.unwrap();
    assert!(written.is_empty());
    // With memory free it goes out in pieces through a small pipe.
    drop(bulk);
    let (mut client, mut server) = tokio::io::duplex(4096);
    let reading = tokio::spawn(async move { read_reply(&mut client).await });
    deliver_responses(Some(large), &mut server, &budget, false)
        .await
        .unwrap();
    drop(server);
    assert_eq!(reading.await.unwrap().code, 0);
    assert_eq!(budget.available_kib(), (128, 128));
}

#[tokio::test]
async fn stalled_bulk_replies_cannot_use_up_the_reserve_a_status_reply_needs() {
    // 128 KiB general memory and a 128 KiB reserve, both shared by replies.
    let budget = Arc::new(admission::Budget::new(256, 128).waiting(Duration::from_millis(200)));
    let held = budget.admit(128 * 1024, false).await.unwrap();
    // Small bulk replies to clients that never read: before, each took
    // reserve memory and held it while its write stalled.
    let mut stalled = Vec::new();
    let mut readers = Vec::new();
    for _ in 0..16 {
        let budget = Arc::clone(&budget);
        let (client, mut server) = tokio::io::duplex(1024);
        readers.push(client);
        let reply = RpcResponse::message(ResponseCode::Success, "x".repeat(16 * 1024));
        stalled.push(tokio::spawn(async move {
            deliver_responses(Some(reply), &mut server, &budget, false).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(budget.available_kib(), (0, 128), "the reserve stays free");
    // Status still gets its reply while the general budget is full.
    let status = RpcResponse::message(ResponseCode::Success, "status");
    let (mut client, mut server) = pair();
    deliver_responses(Some(status), &mut server, &budget, true)
        .await
        .unwrap();
    drop(server);
    assert_eq!(read_reply(&mut client).await.code, 0);
    for reply in stalled {
        let error = reply.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::OutOfMemory);
    }
    drop((held, readers));
    assert_eq!(budget.available_kib(), (128, 128));
}

#[tokio::test]
async fn asynchronous_audit_reply_keeps_the_unlocked_session_over_a_connection() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let expected_session = worker.session_id();
    assert!(expected_session.is_some());
    let mut request = RequestEnvelope::new(ServerCommand::Audit(Default::default()));
    request.expected_session = expected_session.clone();
    let response = request_over_connection(&state, worker, request).await;
    assert_eq!(response.code, ResponseCode::Success as i32);
    assert!(matches!(response.payload, ResponsePayload::Audit(_)));
    assert_eq!(response.session_id, expected_session);
}

#[tokio::test]
async fn duo_poll_preserves_session_through_async_completion_and_delivery() {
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
    // response framing, and decoding use the production path.
    prepared.request = crate::duo::PreparedRequest::mock_get(&format!("http://{address}/requests"));
    let result = finish_external_effect(result, worker, Arc::default(), None).await;
    http.await.unwrap();
    let (mut client, mut server) = pair();
    let delivery = tokio::spawn(async move {
        let memory = admission::Memory::default();
        deliver_responses(result.reply, &mut server, &memory.replies, false)
            .await
            .unwrap();
    });
    let response = read_reply(&mut client).await;
    delivery.await.unwrap();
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
        request_over_connection(&state, worker, RequestEnvelope::new(ServerCommand::Status)),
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
    let lookup = execute(&worker, &state, site_logins("https://example.com")).await;
    let session_id = lookup.response().session_id.clone().unwrap();
    let items = &payload!(&lookup.response().payload, ItemPage).items;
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
            site_logins("https://attacker.example"),
            ServerCommand::BrowserItems(crate::types::BrowserItemQuery {
                kind: Some(crate::types::ItemKind::PaymentCard),
                ..Default::default()
            }),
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
        let response = request_over_connection(&state, worker.clone(), attempt()).await;
        assert_ne!(response.code, ResponseCode::Success as i32);
        assert!(!response.error_message().contains("Too many"));
    }
    let refused = request_over_connection(&state, worker.clone(), attempt()).await;
    assert!(
        refused
            .error_message()
            .contains("Too many incorrect attempts"),
        "{}",
        refused.error_message()
    );
    state.unlock_throttle.lock().unwrap().succeeded();
    let allowed = request_over_connection(&state, worker, attempt()).await;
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
    request_over_connection(&state, worker, envelope).await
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
    let created = request_over_connection(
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
    let unlocked = request_over_connection(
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
    let created = request_over_connection(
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
    let unlocked = request_over_connection(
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
    stream: tokio::io::DuplexStream,
}

impl RawChannel {
    async fn open(
        state: &ConnectionState,
        worker: &VaultWorker,
    ) -> (Self, crate::protocol::channel::ChannelFrame) {
        let (mut stream, server) = pair();
        tokio::spawn(handle_connection(
            server,
            state.clone(),
            worker.clone(),
            false,
        ));
        stream.write_all(PREFACE).await.unwrap();
        let mut greeting = [0; HELLO_LEN];
        stream.read_exact(&mut greeting).await.unwrap();
        let open = RequestEnvelope::new(ServerCommand::OpenChannel);
        stream
            .write_all(&request_frame(&open).unwrap())
            .await
            .unwrap();
        let mut channel = Self { stream };
        let opened = channel.recv().await;
        (channel, opened)
    }

    async fn send(&mut self, request: &RequestEnvelope) {
        self.send_frame(&request_frame(request).unwrap()).await;
    }

    async fn send_frame(&mut self, frame: &[u8]) {
        self.stream.write_all(frame).await.unwrap();
    }

    async fn recv(&mut self) -> crate::protocol::channel::ChannelFrame {
        use crate::protocol::channel::decode_channel_frame;
        let mut header = [0; FRAME_HEADER_LEN];
        tokio::time::timeout(Duration::from_secs(10), self.stream.read_exact(&mut header))
            .await
            .expect("a channel record")
            .unwrap();
        let mut body = vec![0; frame_length(header)];
        self.stream.read_exact(&mut body).await.unwrap();
        decode_channel_frame(&body).unwrap()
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
async fn a_malformed_channel_request_closes_it_and_reports_what_ran() {
    use crate::protocol::channel::ChannelFrame;
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (mut channel, opened) = RawChannel::open(&state, &worker).await;
    assert!(matches!(opened, ChannelFrame::Opened(_)));
    let status = RequestEnvelope::new(ServerCommand::Status);
    channel.send(&status).await;
    let reply = channel.response().await;
    assert_eq!(
        reply.request_id.as_deref(),
        Some(status.request_id.as_str())
    );
    // A frame that is not a request: nothing more runs, and the close names
    // how many requests were accepted, so the client knows the rest did not.
    channel.send_frame(&[0, 0, 0, 2, 0xc1, 0xc1]).await;
    let closed = channel.closed().await;
    assert_eq!(closed.accepted, 1);
    assert!(closed.reason.contains("invalid"), "{}", closed.reason);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn channels_refuse_session_commands_and_bound_requests_in_flight() {
    let state = test_connection_state();
    let worker = test_worker(session(sample_vault()), &state);
    let (mut channel, _) = RawChannel::open(&state, &worker).await;

    let lock = RequestEnvelope::new(ServerCommand::Lock(true));
    channel.send(&lock).await;
    let refused = channel.response().await;
    assert_eq!(refused.code, ResponseCode::Failure as i32);
    assert!(response_text(&refused).contains("its own connection"));
    assert!(worker.session_id().is_some(), "the lock never ran");

    // Hold the vault owner so requests stay in flight.
    let (release, holder) = hold_worker(&worker).await;
    let mut records = Vec::new();
    for _ in 0..=crate::protocol::channel::MAX_CHANNEL_IN_FLIGHT {
        let request = RequestEnvelope::new(ServerCommand::List(SearchFilter::default()));
        records.push(request.request_id.clone());
        channel.send(&request).await;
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
    let (mut channel, _) = RawChannel::open(&state, &worker).await;
    let list = RequestEnvelope::new(ServerCommand::List(SearchFilter::default()));
    channel.send(&list).await;
    assert_eq!(channel.response().await.code, 0);

    // A request queued behind the lock: accepted, but its reply never arrives.
    let (release, holder) = hold_worker(&worker).await;
    let queued = RequestEnvelope::new(ServerCommand::GetSecret(Target::Id(1)));
    channel.send(&queued).await;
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
    let (mut locked, _) = RawChannel::open(&state, &worker).await;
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
    let (mut idle, _) = RawChannel::open(&state, &worker).await;
    let closed = idle.closed().await;
    assert_eq!(closed.accepted, 0);
    assert!(closed.reason.contains("idle"));

    drop(idle);
    let state = test_connection_state();
    let worker = test_worker(VaultSession::Locked, &state);
    let (client, _root, _accepted) = serve_authenticated_clients(&state, worker.clone()).await;
    let mut held = Vec::new();
    for _ in 0..crate::protocol::channel::MAX_CHANNELS {
        let (channel, opened) = RawChannel::open(&state, &worker).await;
        assert!(matches!(
            opened,
            crate::protocol::channel::ChannelFrame::Opened(_)
        ));
        held.push(channel);
    }
    let (_, refused) = RawChannel::open(&state, &worker).await;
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
async fn persistent_clients_reconnect_to_a_restarted_server() {
    let state = test_connection_state();
    let root = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(root.path());
    let client = crate::client::AuthenticatedClient::at(endpoint.clone()).persistent();

    // Opened as a starting server does: the name may still be held for a moment.
    let open = || listener::Listener::open(&endpoint);
    // Stopping it closes the listener and waits until every connection has
    // closed, as when the server process exits.
    let serve = |mut listener: listener::Listener, state: ConnectionState| {
        let worker = test_worker(VaultSession::Locked, &state);
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok(Some(stream)) => {
                            connections.spawn(handle_connection(
                                stream,
                                state.clone(),
                                worker.clone(),
                                false,
                            ));
                        }
                        Ok(None) => {}
                        Err(_) => break,
                    },
                    _ = &mut stopped => break,
                }
            }
            drop(listener);
            connections.shutdown().await;
        });
        (stop, task)
    };
    let (stop_first, first) = serve(open().await.unwrap(), state.clone());
    let asking = client.clone();
    let ask = move || {
        asking
            .request_response(ServerCommand::Status)
            .map(|r| r.code)
    };
    let ask_again = ask.clone();
    assert_eq!(tokio::task::spawn_blocking(ask).await.unwrap().unwrap(), 0);

    // The server process ends: its listener and every connection close.
    let _ = stop_first.send(());
    first.await.unwrap();
    let _second = serve(open().await.unwrap(), test_connection_state());
    assert_eq!(
        tokio::task::spawn_blocking(ask_again)
            .await
            .unwrap()
            .unwrap(),
        0,
        "the next request reconnects to the new server"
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
        &request_over_connection(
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

/// One request on a new connection to `endpoint`, as a one-shot client
/// sends it but without its Windows shutdown wait, which would wait for this
/// test process to exit.
fn request_at(endpoint: &std::path::Path, command: ServerCommand) -> RpcResponse {
    use std::io::{Read, Write};
    let mut stream = crate::endpoint::connect(endpoint, Duration::from_secs(5)).unwrap();
    stream.write_all(PREFACE).unwrap();
    let mut greeting = [0; HELLO_LEN];
    stream.read_exact(&mut greeting).unwrap();
    stream
        .write_all(&request_frame(&RequestEnvelope::new(command)).unwrap())
        .unwrap();
    let mut header = [0; FRAME_HEADER_LEN];
    stream.read_exact(&mut header).unwrap();
    let mut body = vec![0; frame_length(header)];
    stream.read_exact(&mut body).unwrap();
    decode_responses(&body).unwrap()
}

/// A stop request is answered while the server still has shutdown work to
/// do, and on Unix `pm kill` returns at once. The next command must find no
/// server or a new one, never the stopping one, and a server started then
/// waits for the stopping one instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_after_a_stop_reply_never_reach_the_stopping_server() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    fs::create_dir(&data).unwrap();
    let endpoint = test_endpoint(root.path());
    let listener = listener::Listener::open(&endpoint).await.unwrap();
    let mut state = test_connection_state();
    let (requests, stop) = mpsc::channel(1);
    state.stop = Stopper {
        requests,
        endpoint: Some(listener.address()),
        close_within: ENDPOINT_CLOSE_TIMEOUT,
    };
    state.instance_lock = Some(Arc::new(instance_lock::acquire_server_lock(&data).unwrap()));
    let worker = test_worker(VaultSession::Locked, &state);
    // The shutdown's lock step waits until the test lets it finish.
    let (finish_lock, lock_step) = std::sync::mpsc::channel::<()>();
    let (accept_state, accept_worker) = (state.clone(), worker.clone());
    let stopping = tokio::spawn(async move {
        let replied = accept_until_stopped(listener, stop, move |stream| {
            tokio::spawn(handle_connection(
                stream,
                accept_state.clone(),
                accept_worker.clone(),
                false,
            ));
        })
        .await;
        worker
            .with_session(move |_| lock_step.recv())
            .await
            .unwrap()
            .unwrap();
        worker.lock().await;
        // As the server does before it exits.
        replied.expect("a stop request").await.unwrap_err();
        // The data directory is released last, as when the process exits.
        drop(state);
    });

    let kill_at = endpoint.clone();
    let stopped = tokio::task::spawn_blocking(move || request_at(&kill_at, ServerCommand::Kill))
        .await
        .unwrap();
    assert_eq!(stopped.code, ResponseCode::Success as i32);
    assert!(response_text(&stopped).contains("Server stopped."));

    // `pm status`: the shutdown is still running, and the client sees a
    // stopped server, so it shows the usual hint.
    let client = crate::client::AuthenticatedClient::at(endpoint.clone());
    let status = client.clone();
    let after =
        tokio::task::spawn_blocking(move || status.request_response_tracked(ServerCommand::Status))
            .await
            .unwrap();
    match after {
        Err(failure) => assert!(failure.not_connected(), "{}", failure.message),
        Ok(reply) => panic!("the stopping server answered with code {}", reply.code),
    }

    // `pm start`: the stopping server still owns the data directory.
    let (busy_tx, busy) = std::sync::mpsc::channel();
    let lock_at = data.clone();
    let starting = tokio::task::spawn_blocking(move || {
        instance_lock::acquire_server_lock_after_stop(&lock_at, Duration::from_secs(60), || {
            let _ = busy_tx.send(());
            false
        })
    });
    tokio::task::spawn_blocking(move || busy.recv())
        .await
        .unwrap()
        .expect("the start found the directory owned and did not fail");
    finish_lock.send(()).unwrap();
    stopping.await.unwrap();
    let lock = starting.await.unwrap().unwrap().expect("no server answers");

    // The new server's endpoint outlives the old server, which is gone.
    let mut state = test_connection_state();
    state.instance_lock = Some(Arc::new(lock));
    let (_stop, stop) = mpsc::channel(1);
    let worker = test_worker(VaultSession::Locked, &state);
    let listener = listener::Listener::open(&endpoint).await.unwrap();
    tokio::spawn(accept_until_stopped(listener, stop, move |stream| {
        tokio::spawn(handle_connection(
            stream,
            state.clone(),
            worker.clone(),
            false,
        ));
    }));
    let reply = tokio::task::spawn_blocking(move || client.request_response(ServerCommand::Status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.code, ResponseCode::Success as i32);
}

/// A stop request whose endpoint does not close in time (here the accept
/// loop is held, as by a blocked accept) is not reported as a success.
/// New clients already find no server on Unix, and the shutdown goes on once
/// the accept loop moves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_is_reported_only_once_the_endpoint_closed() {
    let root = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(root.path());
    let listener = listener::Listener::open(&endpoint).await.unwrap();
    let mut state = test_connection_state();
    let (requests, stop) = mpsc::channel(1);
    state.stop = Stopper {
        requests,
        endpoint: Some(listener.address()),
        close_within: Duration::from_millis(50),
    };
    let worker = test_worker(VaultSession::Locked, &state);
    // The accept loop stops in `serve` until the test releases it.
    let (held_tx, held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let accepting = tokio::spawn(accept_until_stopped(listener, stop, move |_stream| {
        let _ = held_tx.send(());
        let _ = released.recv();
    }));
    let at = endpoint.clone();
    let _holding = tokio::task::spawn_blocking(move || {
        crate::endpoint::connect(&at, Duration::from_secs(5)).unwrap()
    })
    .await
    .unwrap();
    tokio::task::spawn_blocking(move || held.recv().unwrap())
        .await
        .unwrap();

    let reply = request_over_connection(
        &state,
        worker.clone(),
        RequestEnvelope::new(ServerCommand::Kill),
    )
    .await;
    assert_eq!(reply.code, ResponseCode::Failure as i32);
    assert!(response_text(&reply).contains("did not stop accepting connections"));
    #[cfg(unix)]
    {
        assert!(!endpoint.exists());
        let client = crate::client::AuthenticatedClient::at(endpoint.clone());
        let failure = tokio::task::spawn_blocking(move || {
            client.request_response_tracked(ServerCommand::Status)
        })
        .await
        .unwrap()
        .expect_err("a new client reached the stopping server");
        assert!(failure.not_connected(), "{}", failure.message);
    }

    // Released, the accept loop sees the stop request and closes.
    release.send(()).unwrap();
    drop(release);
    let replied = accepting.await.unwrap().expect("the stop request arrived");
    replied.await.unwrap_err();
}

/// Connections that reached the endpoint before it closes are answered,
/// not reset, and nothing can connect afterwards.
#[tokio::test]
async fn closing_the_endpoint_returns_connections_already_waiting() {
    let root = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(root.path());
    let listener = listener::Listener::open(&endpoint).await.unwrap();
    let at = endpoint.clone();
    // Connected, but never accepted.
    let waiting = tokio::task::spawn_blocking(move || {
        crate::endpoint::connect(&at, Duration::from_secs(5)).unwrap()
    })
    .await
    .unwrap();
    let arrived = listener.close().await;
    assert_eq!(arrived.len(), 1);
    let at = endpoint.clone();
    let after = tokio::task::spawn_blocking(move || {
        crate::endpoint::connect(&at, Duration::from_millis(200)).map(drop)
    })
    .await
    .unwrap();
    assert!(after.is_err(), "a client connected to a closed endpoint");
    #[cfg(unix)]
    assert!(!endpoint.exists());

    // The waiting client is served like any other.
    let state = test_connection_state();
    state.stopping.store(true, Ordering::Release);
    let worker = test_worker(VaultSession::Locked, &state);
    let serving = tokio::spawn(handle_connection(
        arrived.into_iter().next().unwrap(),
        state,
        worker,
        false,
    ));
    let reply = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut stream = waiting;
        stream.write_all(PREFACE).unwrap();
        let mut greeting = [0; HELLO_LEN];
        stream.read_exact(&mut greeting).unwrap();
        stream
            .write_all(
                &request_frame(&RequestEnvelope::new(ServerCommand::List(
                    SearchFilter::default(),
                )))
                .unwrap(),
            )
            .unwrap();
        let mut header = [0; FRAME_HEADER_LEN];
        stream.read_exact(&mut header).unwrap();
        let mut body = vec![0; frame_length(header)];
        stream.read_exact(&mut body).unwrap();
        decode_responses(&body).unwrap()
    })
    .await
    .unwrap();
    serving.await.unwrap();
    assert!(response_text(&reply).contains("Server is stopping."));
}

/// The browser's first page of logins saved for `origin`.
fn site_logins(origin: &str) -> ServerCommand {
    ServerCommand::BrowserItems(crate::types::BrowserItemQuery {
        origin: Some(origin.into()),
        ..Default::default()
    })
}
