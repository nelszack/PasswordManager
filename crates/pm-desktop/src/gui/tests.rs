use super::*;
use pm_service::protocol::{OperationReceipt, OperationState, RpcResponse, ServerStatus};

// Construct clients directly: AuthenticatedClient::new initializes the real
// application data directory, which GUI state tests must never touch.
pub(super) fn app() -> App {
    App::new(
        Config::default(),
        AuthenticatedClient {
            endpoint: std::path::PathBuf::from("unused-test-endpoint"),
            connect_timeout: Duration::from_millis(1),
            io_timeout: Duration::from_millis(1),
            max_response: 1024,
            breach_timeout: Duration::from_millis(1),
            persistent: Default::default(),
        },
    )
}

impl App {
    /// Deliver a worker completion through the same serial/context checks as the event loop.
    pub(super) fn finish_task(&mut self, serial: u64, job: Job, result: Result<Reply, Failure>) {
        let _ = self.update(Message::Finished(serial, job, Arc::new(result)));
    }
}

pub(super) fn item() -> ItemDetail {
    ItemDetail {
        attachments: vec![],
        tags: vec![],
        favorite: false,
        id: 1,
        revision: 3,
        name: "Example".into(),
        username: Some("alice".into()),
        kind: ItemKind::Login,
        urls: vec!["https://example.test".into()],
        notes: Some("private note".into()),
        password: Some("stored-secret".into()),
        has_secret: true,
        fields: vec![],
        has_totp: false,
        has_duo: false,
        otp_mode: None,
        is_passkey: false,
        created: String::new(),
        modified: String::new(),
    }
}

/// A plain login row for list, filter and selection tests.
pub(super) fn summary(id: usize) -> ItemSummary {
    ItemSummary {
        tags: vec![],
        favorite: false,
        id,
        revision: 1,
        name: format!("Item {id}"),
        username: None,
        kind: ItemKind::Login,
        urls: vec![],
        has_totp: false,
        has_duo: false,
    }
}

pub(super) fn server_reply(response: RpcResponse) -> Reply {
    Reply::Server {
        response: Box::new(response),
        vaults: vec![],
        pending: vec![],
    }
}

pub(super) fn reply(payload: ResponsePayload, session: Option<&str>) -> Reply {
    let mut response = RpcResponse::success(payload);
    response.session_id = session.map(str::to_owned);
    server_reply(response)
}

fn unlocked() -> App {
    let mut app = app();
    app.connection.running = true;
    app.connection.session = Some("a".repeat(64));
    app.vault.item = Some(item());
    app.vault.editor = Editor::new(Draft::from_item(&item()));
    app.connection.master = "master-secret".into();
    app.generation.value = "generated-secret".into();
    app.vault.query = "query".into();
    app
}

#[test]
fn session_changes_clear_displayed_secrets_drafts_and_generator() {
    let new_session = "b".repeat(64);
    for (label, locked, session) in [
        ("external lock", true, None),
        ("new unlock session", false, Some(new_session.as_str())),
    ] {
        let mut app = unlocked();
        let _ = app.complete(
            Job::Status,
            reply(
                ResponsePayload::Status(ServerStatus::new(locked, None)),
                session,
            ),
        );
        assert_eq!(app.connection.session.as_deref(), session, "{label}");
        assert!(app.vault.item.is_none(), "{label}");
        assert!(app.vault.editor.is_none(), "{label}");
        assert!(app.generation.value.is_empty(), "{label}");
        if locked {
            assert!(app.connection.master.is_empty(), "{label}");
            assert!(app.vault.query.is_empty(), "{label}");
        }
    }
}

#[test]
fn locking_invalidates_an_in_flight_reveal_reply() {
    let mut app = unlocked();
    let old_serial = app.serial;
    let _ = app.update(Message::Lock);
    assert!(app.serial > old_serial);
    app.finish_task(
        old_serial,
        Job::Reveal,
        Ok(reply(ResponsePayload::Item(item()), Some(&"a".repeat(64)))),
    );
    assert!(app.vault.item.is_none());
    assert!(app.connection.session.is_none());
}

#[test]
fn ordinary_status_polling_preserves_an_unlock_form() {
    let mut app = app();
    app.connection.master = "still-typing".into();
    let _ = app.complete(
        Job::Status,
        reply(ResponsePayload::Status(ServerStatus::new(true, None)), None),
    );
    assert_eq!(app.connection.master.expose(), "still-typing");
}

#[test]
fn passive_polling_does_not_disable_inputs_or_swallow_edits() {
    let mut app = unlocked();
    let _ = app.status();
    assert!(app.polling());
    assert!(!app.busy());
    let _ = app.update(Message::Name("Typed during a poll".into()));
    assert_eq!(
        app.vault.editor.as_ref().unwrap().name,
        "Typed during a poll"
    );
    assert!(app.vault.editor.as_ref().unwrap().dirty);
}

#[test]
fn importing_into_a_new_vault_selects_the_file_the_server_named() {
    use workflows::Action;
    let mut app = app();
    app.connection.running = true;
    app.connection.vaults = vec!["old.enc".into()];
    app.connection.vault = Some("old.enc".into());
    app.workspace.files.import_new = true;
    let report = pm_service::vault::ImportReport {
        total: 1,
        added: 1,
        vault_file: Some("new.enc".into()),
        ..Default::default()
    };
    let _ = app.complete(
        Job::Workflow(Action::Import),
        reply(ResponsePayload::ImportReport(report), None),
    );
    assert_eq!(app.connection.vault.as_deref(), Some("new.enc"));
    // The status that follows lists the new file and keeps it selected.
    app.request_state = RequestState::Idle;
    let _ = app.complete(
        Job::Status,
        Reply::Server {
            response: Box::new(RpcResponse::success(ResponsePayload::Status(
                ServerStatus::new(true, None),
            ))),
            vaults: vec!["new.enc".into(), "old.enc".into()],
            pending: vec![],
        },
    );
    assert_eq!(app.connection.vault.as_deref(), Some("new.enc"));
}

#[test]
fn uncertain_operations_block_writes_and_remain_reviewable_from_both_origins() {
    for (label, lost_reply) in [("lost reply", true), ("restored journal", false)] {
        let mut app = if lost_reply { unlocked() } else { app() };
        let id = "f".repeat(32);
        if lost_reply {
            app.finish_task(
                app.serial,
                Job::Save,
                Err(Failure {
                    message: "reply lost".into(),
                    uncertain_operation: Some(id.clone()),
                }),
            );
            assert!(app.vault.editor.is_none());
            assert!(app.vault.item.as_ref().unwrap().password.is_none());
        } else {
            let _ = app.complete(
                Job::Connect,
                Reply::Server {
                    response: Box::new(RpcResponse::success(ResponsePayload::Status(
                        ServerStatus::new(true, None),
                    ))),
                    vaults: vec![],
                    pending: vec![id.clone()],
                },
            );
        }
        assert_eq!(
            app.recovery.id().map(String::as_str),
            Some(id.as_str()),
            "{label}"
        );
        assert!(!app.writes_allowed(), "{label}");
        let _ = app.complete(
            Job::Reconcile,
            reply(
                ResponsePayload::Operation(OperationReceipt {
                    operation_id: id.clone(),
                    state: OperationState::Unknown,
                    revision: None,
                }),
                None,
            ),
        );
        assert!(app.recovery.reviewed(), "{label}");
        assert_eq!(
            app.recovery.id().map(String::as_str),
            Some(id.as_str()),
            "{label}"
        );
        assert!(
            !app.writes_allowed(),
            "review must not authorize replay: {label}"
        );
    }
}

#[test]
fn desktop_reconcile_holds_every_state_that_needs_review_for_acknowledgement() {
    let id = "e".repeat(32);
    for state in OperationState::ALL {
        let mut app = app();
        app.recovery = Recovery::AwaitingOutcome(id.clone());
        let _ = app.complete(
            Job::Reconcile,
            reply(
                ResponsePayload::Operation(OperationReceipt {
                    operation_id: id.clone(),
                    state,
                    revision: None,
                }),
                None,
            ),
        );
        // Desktop policy: CommittedDurabilityUnknown blocks like Unknown.
        let (reviewed, cleared, notice) = match state {
            OperationState::Committed => (false, true, "previous change completed"),
            OperationState::Failed => (false, true, "previous change failed"),
            OperationState::Pending => (false, false, "still running"),
            OperationState::Unknown | OperationState::CommittedDurabilityUnknown => {
                (true, false, "durability is uncertain")
            }
        };
        assert_eq!(app.recovery.reviewed(), reviewed, "{state:?}");
        assert_eq!(app.recovery.id().is_none(), cleared, "{state:?}");
        assert!(app.notice.contains(notice), "{state:?}: {}", app.notice);
        assert_eq!(
            backend::journal_may_forget(state),
            cleared,
            "the journal keeps exactly what reconcile keeps: {state:?}"
        );
    }
}

#[test]
fn a_committed_reply_with_uncertain_durability_stays_open_for_review() {
    let id = "d".repeat(32);
    for state in OperationState::ALL {
        let mut app = unlocked();
        let mut response = RpcResponse::success(ResponsePayload::Message("ok".into()));
        response.session_id = app.connection.session.clone();
        response.operation = Some(OperationReceipt {
            operation_id: id.clone(),
            state,
            revision: None,
        });
        let _ = app.complete(Job::Local, server_reply(response));
        assert_eq!(
            app.recovery.id() == Some(&id),
            state == OperationState::CommittedDurabilityUnknown,
            "{state:?}"
        );
    }
}

#[test]
fn revealing_expires_before_watch_refresh_and_focus_loss_hides_it_immediately() {
    let mut app = account_app(true);
    let _ = app.workflow(workflows::Event::Toggle(workflows::Toggle::WatchDuo, true));
    app.request_state = RequestState::Idle;
    let now = Instant::now();
    app.connection.last_status = now;
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(5));
    app.vault.item.as_mut().unwrap().password = Some("revealed secret".into());
    app.vault.reveal_until = Some(now - Duration::from_secs(1));
    app.generation.value = "expired generated secret".into();
    app.generation
        .value
        .set_deadline(now - Duration::from_secs(1));
    app.generation.stats = "old assessment".into();
    app.generation.value.set_visible(true);
    let _ = app.update(Message::Tick(now));
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    assert!(app.generation.value.is_empty());
    assert!(app.generation.stats.is_empty());
    assert!(app.generation.value.deadline().is_none());
    assert!(!app.generation.value.visible());
    assert!(
        app.polling(),
        "Duo watching should still refresh after expiry"
    );
    app.vault.item = Some(item());
    app.generation.value.set_visible(true);
    let _ = app.update(Message::HideSecrets);
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    assert!(!app.generation.value.visible());
}

#[test]
fn focus_loss_invalidates_a_reveal_that_has_not_returned_yet() {
    let mut app = unlocked();
    let _ = app.request(
        Job::Reveal,
        ServerCommand::ManagementItem {
            id: 1,
            reveal: true,
        },
        Some(3),
    );
    let serial = app.serial;
    let _ = app.update(Message::HideSecrets);
    app.finish_task(
        serial,
        Job::Reveal,
        Ok(reply(ResponsePayload::Item(item()), Some(&"a".repeat(64)))),
    );
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    assert!(!app.busy());
    assert!(app.vault.reveal_until.is_none());
}

#[test]
fn navigation_requires_an_explicit_discard_of_unsaved_edits() {
    let mut app = unlocked();
    app.vault.editor.as_mut().unwrap().dirty = true;
    let _ = app.update(Message::Navigate(Navigate::New));
    assert!(app.vault.editor.deferred().is_some());
    assert_eq!(app.vault.editor.as_ref().unwrap().id, Some(1));
    let _ = app.update(Message::Discard);
    assert!(app.vault.editor.deferred().is_none());
    assert!(app.vault.editor.as_ref().unwrap().id.is_none());
}

#[test]
fn secret_input_messages_have_redacted_debug_output() {
    for message in [
        Message::Master("sensitive-value".into()),
        Message::Password("sensitive-value".into()),
        Message::ConfirmMaster("sensitive-value".into()),
    ] {
        assert!(!format!("{message:?}").contains("sensitive-value"));
    }
}

#[test]
fn saved_settings_refresh_the_form() {
    let mut app = app();
    let mut conf = Config::default();
    conf.genpass.length = 24;
    conf.genpass.copy = false;
    conf.genpass.stats = true;
    conf.copy.passwords = false;
    conf.clipboard.timeout = 30;
    conf.unlock.timeout = 3600;
    conf.unlock.vault_id = Some("selected.enc".into());
    conf.recovery.password_history_limit = 25;
    conf.recovery.trash_retention_days = 30;
    let _ = app.complete(
        Job::Settings,
        Reply::Settings {
            conf: conf.clone(),
            restart_required: false,
        },
    );
    assert_eq!(app.conf, conf);
    assert_eq!(app.settings.history_limit, "25");
    assert_eq!(app.settings.trash_retention, "30");
    assert_eq!(app.connection.vault.as_deref(), Some("selected.enc"));
    assert_eq!(app.generation.length, "24");
    assert!(!app.settings.generator_copy);
    assert!(!app.settings.password_copy);
    assert!(app.settings.stats);
}

#[test]
fn generator_preferences_do_not_change_unsaved_settings() {
    let mut app = app();
    let _ = app.update(Message::GeneratorLength("64".into()));
    assert_eq!(
        app.settings.length,
        Config::default().genpass.length.to_string()
    );
    let _ = app.update(Message::SettingChanged(SettingsField::Length, "32".into()));
    assert_eq!(app.generation.length, "64");
}

#[test]
fn choosing_a_key_fills_the_path_without_unlocking_and_cancel_preserves_input() {
    let mut app = app();
    app.connection.master = "pending-password".into();
    app.connection.key_path = "original.key".into();
    let _ = app.complete(Job::PickKey, Reply::KeyFile(None));
    assert_eq!(app.connection.key_path.expose(), "original.key");
    assert_eq!(app.connection.master.expose(), "pending-password");
    let _ = app.complete(Job::PickKey, Reply::KeyFile(Some("selected.key".into())));
    assert_eq!(app.connection.key_path.expose(), "selected.key");
    assert!(app.connection.master.is_empty());
    assert!(app.connection.session.is_none());
    assert!(!app.busy());
}

#[test]
fn discarding_multiline_replacement_clears_both_the_display_and_submitted_value() {
    let mut app = unlocked();
    let draft = app.vault.editor.as_mut().unwrap();
    draft.multiline = true;
    draft.replace_password = true;
    draft.password = "synthetic replacement\nsecond line".into();
    draft.secret_editor = text_editor::Content::with_text(draft.password.expose());
    let _ = app.update(Message::ReplacePassword(false));
    let draft = app.vault.editor.as_ref().unwrap();
    assert!(draft.password.is_empty());
    assert!(draft.secret_editor.text().is_empty());
    let ServerCommand::Update(command) = draft.command().unwrap() else {
        panic!()
    };
    assert!(command.entry.password.is_none());
    let _ = app.update(Message::ReplacePassword(true));
    let draft = app.vault.editor.as_ref().unwrap();
    let ServerCommand::Update(command) = draft.command().unwrap() else {
        panic!()
    };
    assert_eq!(
        command.entry.password.unwrap().expose(),
        draft.secret_editor.text()
    );
}

#[test]
fn hiding_multiline_input_masks_it_without_discarding_the_replacement() {
    let mut app = unlocked();
    let replacement = "synthetic private key\nsecond line";
    let _ = app.update(Message::Password(replacement.into()));
    let _ = app.update(Message::MultilineSecret(true));
    assert!(
        app.vault
            .editor
            .as_ref()
            .unwrap()
            .secret_editor
            .text()
            .contains(replacement)
    );
    let _ = app.update(Message::HideSecrets);
    // Input queued by the old visible editor cannot replace the retained
    // password after its editor buffer has been cleared.
    let _ = app.update(Message::SecretEdit(text_editor::Action::Edit(
        text_editor::Edit::Insert('x'),
    )));
    let draft = app.vault.editor.as_ref().unwrap();
    assert!(!draft.multiline);
    assert!(draft.secret_editor.text().is_empty());
    let ServerCommand::Update(command) = draft.command().unwrap() else {
        panic!()
    };
    assert_eq!(command.entry.password.unwrap().expose(), replacement);

    let _ = app.update(Message::MultilineSecret(true));
    assert!(
        app.vault
            .editor
            .as_ref()
            .unwrap()
            .secret_editor
            .text()
            .contains(replacement)
    );
    let _ = app.update(Message::MultilineSecret(false));
    assert!(
        app.vault
            .editor
            .as_ref()
            .unwrap()
            .secret_editor
            .text()
            .is_empty()
    );
    let _ = app.generate();
    let draft = app.vault.editor.as_ref().unwrap();
    assert!(!draft.password.is_empty());
    assert!(draft.secret_editor.text().is_empty());
}

#[test]
fn hotp_generation_refreshes_the_revision_before_the_next_item_action() {
    use pm_service::{
        protocol::AuthenticatorResponse,
        types::{PasswordEntry, TypedEntry},
        vault::{Vault, VaultCredentials},
    };
    let mut vault = Vault::memory();
    let mut key =
        VaultCredentials::from(PasswordType::Password("synthetic fixture password".into()));
    vault
        .add_typed_entry(
            TypedEntry {
                tags: vec![],
                favorite: false,
                entry: PasswordEntry {
                    name: "Synthetic account".into(),
                    username: None,
                    password: "synthetic secret".into(),
                    url: None,
                    notes: None,
                    copy: false,
                },
                kind: ItemKind::Login,
                additional_urls: vec![],
                custom_fields: vec![],
            },
            &mut key,
        )
        .unwrap();
    vault
        .set_totp(
            Target::Id(1),
            "otpauth://hotp/Synthetic?secret=JBSWY3DPEHPK3PXP&counter=0",
            &mut key,
        )
        .unwrap();
    let mut app = app();
    app.connection.running = true;
    app.connection.session = Some("a".repeat(64));
    app.vault.items = vault
        .management_list(SearchFilter::default())
        .unwrap()
        .items;
    app.workspace.selected = Some(workflows::Choice {
        id: 1,
        label: "Synthetic account".into(),
    });
    for expected_counter in 0..2 {
        let prepared = app
            .workspace
            .prepare(workflows::Action::ShowOtp(false), &app)
            .unwrap();
        assert_eq!(vault.revision(1), prepared.revision);
        let code = vault.current_otp(Target::Id(1), &mut key).unwrap();
        assert_eq!(code.counter, Some(expected_counter));
        let payload = ResponsePayload::Authenticator(AuthenticatorResponse {
            code: code.code.as_str().into(),
            expires_in: code.expires_in,
            counter: code.counter,
            mode: "hotp".into(),
        });
        let _ = app.complete(
            Job::Workflow(workflows::Action::ShowOtp(false)),
            reply(payload, Some(&"a".repeat(64))),
        );
        assert!(
            app.busy(),
            "controls must wait for the refreshed item revision"
        );
        let result = reply(
            ResponsePayload::ItemPage(vault.management_list(SearchFilter::default()).unwrap()),
            Some(&"a".repeat(64)),
        );
        app.finish_task(app.serial, Job::List, Ok(result));
        assert!(!app.busy());
        let next = app
            .workspace
            .prepare(workflows::Action::History, &app)
            .unwrap();
        assert_eq!(next.revision, vault.revision(1));
    }
}

#[test]
fn generation_uses_reloaded_defaults_without_overwriting_unsaved_settings() {
    let mut app = app();
    app.tab = Tab::Generator;
    app.settings.edit(SettingsField::Length, "40".into());
    let mut conf = app.conf.clone();
    conf.genpass.copy = false;
    conf.genpass.stats = true;
    conf.genpass.length = 24;
    let _ = app.complete(Job::Reload(Then::Generate), Reply::Configuration(conf));
    assert_eq!(app.generation.value.len(), 24);
    assert!(!app.generation.stats.is_empty());
    assert!(
        !app.busy(),
        "external no-copy preference must prevent auto copying"
    );
    assert_eq!(app.settings.length, "40");
}

#[test]
fn opening_the_generator_previews_a_value_without_copying_and_options_refresh_it() {
    let mut app = app();
    app.conf.genpass.copy = true;
    let _ = app.update(Message::Tab(Tab::Generator));
    let first = app.generation.value.expose().to_owned();
    assert!(!first.is_empty(), "opening the tab shows a value");
    assert!(!app.generation.value.visible(), "the preview starts hidden");
    assert!(!app.busy(), "a preview never copies to the clipboard");
    let _ = app.update(Message::GeneratorLength("32".into()));
    assert_eq!(app.generation.value.len(), 32);
    let _ = app.update(Message::GeneratorLength("0".into()));
    assert_eq!(
        app.generation.value.len(),
        32,
        "invalid input keeps the last value"
    );
    let _ = app.update(Message::Passphrase(true));
    assert!(app.generation.value.expose().contains('-'));
}

fn editor_summary(item: &ItemDetail) -> ItemSummary {
    ItemSummary {
        revision: item.revision,
        name: item.name.clone(),
        username: item.username.clone(),
        kind: item.kind,
        urls: item.urls.clone(),
        has_totp: item.has_totp,
        has_duo: item.has_duo,
        ..summary(item.id)
    }
}

fn editor_app() -> App {
    let mut app = unlocked();
    app.vault
        .items
        .push(editor_summary(app.vault.item.as_ref().unwrap()));
    app.workspace.authenticator.configuration = "JBSWY3DPEHPK3PXP".into();
    app.workspace.authenticator.activation = "synthetic-unused-activation".into();
    app
}

fn finish_editor_refresh(app: &mut App, mut updated: ItemDetail) {
    updated.password = None; // Management reads never reveal the primary secret.
    app.finish_task(
        app.serial,
        Job::RefreshItem(updated.id, ItemIntent::Edit),
        Ok(reply(
            ResponsePayload::ItemPage(pm_service::vault::ItemPage {
                truncated: false,
                cursor: None,
                revision: 0,
                facets: None,
                items: vec![editor_summary(&updated)],
                total: 1,
            }),
            Some(&"a".repeat(64)),
        )),
    );
    assert!(app.busy(), "wait for the matching detail revision too");
    app.finish_task(
        app.serial,
        Job::OpenItem(updated.id, ItemIntent::Edit),
        Ok(reply(ResponsePayload::Item(updated), Some(&"a".repeat(64)))),
    );
    assert!(!app.busy());
}

#[test]
fn editor_authenticator_actions_bind_to_the_edited_item_instead_of_tools_selection() {
    let mut app = editor_app();
    let mut other = app.vault.items[0].clone();
    other.id = 2;
    other.revision = 22;
    other.name = "Other item selected in Tools".into();
    app.workspace.selected = Some(workflows::Choice {
        id: other.id,
        label: other.name.clone(),
    });
    app.vault.items.push(other);
    for action in [
        workflows::Action::SetOtp,
        workflows::Action::RemoveOtp,
        workflows::Action::EnrollDuo,
        workflows::Action::EnrollPasscodes,
        workflows::Action::RemoveDuo,
    ] {
        let prepared = app.workspace.prepare(action, &app).unwrap();
        assert_eq!(prepared.command.revision_target(), Some(&Target::Id(1)));
        assert_eq!(prepared.revision, Some(3));
        assert_eq!(prepared.session, app.connection.session);
        assert!(prepared.confirmation.is_some());
    }
    app.vault.items[0].revision += 1;
    assert!(
        app.workspace
            .prepare(workflows::Action::SetOtp, &app)
            .is_err(),
        "a refreshed summary must not silently rebase an old editor"
    );
    app.vault.editor = Editor::new(Draft::default());
    assert!(
        app.workspace
            .prepare(workflows::Action::SetOtp, &app)
            .is_err(),
        "new unsaved items must not fall back to a Tools selection"
    );
}

#[test]
fn editing_credential_fields_cancels_authenticator_confirmation_and_blocks_dirty_changes() {
    let mut app = editor_app();
    let _ = app.update(Message::Workflow(workflows::Event::Run(
        workflows::Action::SetOtp,
    )));
    assert!(app.workspace.prepared.is_some());
    let _ = app.update(Message::Name("Changed name".into()));
    assert!(app.workspace.prepared.is_none());
    assert!(
        app.workspace
            .prepare(workflows::Action::SetOtp, &app)
            .is_err()
    );
    let serial = app.serial;
    let _ = app.update(Message::Workflow(workflows::Event::Confirm));
    assert_eq!(
        app.serial, serial,
        "cancelled confirmation must not dispatch a mutation"
    );
    assert_eq!(app.vault.editor.as_ref().unwrap().name, "Changed name");
}

#[test]
fn authenticator_mutations_keep_the_editor_open_with_fresh_status_and_revision() {
    for action in [
        workflows::Action::SetOtp,
        workflows::Action::RemoveOtp,
        workflows::Action::EnrollDuo,
        workflows::Action::EnrollPasscodes,
        workflows::Action::RemoveDuo,
    ] {
        let mut app = editor_app();
        let _ = app.complete(
            Job::Workflow(action),
            reply(
                ResponsePayload::Message("Authenticator updated".into()),
                Some(&"a".repeat(64)),
            ),
        );
        assert!(app.busy());
        assert!(
            app.vault.editor.is_none(),
            "never edit using the previous revision during refresh"
        );
        assert!(app.workspace.authenticator.activation.is_empty());
        assert!(app.workspace.authenticator.configuration.is_empty());
        let mut updated = item();
        updated.revision = 4;
        updated.has_totp = action != workflows::Action::RemoveOtp;
        updated.has_duo = action == workflows::Action::EnrollDuo;
        finish_editor_refresh(&mut app, updated.clone());
        assert_eq!(app.tab, Tab::Vault);
        let draft = app.vault.editor.as_ref().unwrap();
        assert_eq!(draft.id, Some(1));
        assert_eq!(draft.revision, Some(4));
        assert!(!draft.dirty && draft.password.is_empty());
        assert_eq!(app.vault.item.as_ref().unwrap().has_totp, updated.has_totp);
        assert_eq!(app.vault.item.as_ref().unwrap().has_duo, updated.has_duo);
        app.workspace.authenticator.configuration = "JBSWY3DPEHPK3PXP".into();
        assert_eq!(
            app.workspace
                .prepare(workflows::Action::SetOtp, &app)
                .unwrap()
                .revision,
            Some(4)
        );
    }
}

#[test]
fn save_and_continue_editing_preserves_edits_until_saved_and_reopens_the_current_revision() {
    let mut app = editor_app();
    let _ = app.update(Message::Name("Updated credential".into()));
    let _ = app.update(Message::SaveAndEdit);
    assert!(app.busy());
    assert_eq!(
        app.vault.editor.as_ref().unwrap().name,
        "Updated credential"
    );
    app.finish_task(
        app.serial,
        Job::Reload(Then::SaveEditor),
        Ok(Reply::Configuration(Config::default())),
    );
    assert!(app.busy());
    assert!(app.vault.editor.as_ref().unwrap().dirty);
    app.finish_task(
        app.serial,
        Job::SaveEditor,
        Ok(reply(
            ResponsePayload::Message("Item saved".into()),
            Some(&"a".repeat(64)),
        )),
    );
    let mut updated = item();
    updated.name = "Updated credential".into();
    updated.revision = 4;
    finish_editor_refresh(&mut app, updated);
    let draft = app.vault.editor.as_ref().unwrap();
    assert_eq!(draft.name, "Updated credential");
    assert_eq!(draft.revision, Some(4));
    assert!(!draft.dirty);
}

#[test]
fn locking_during_editor_refresh_prevents_the_old_editor_from_reappearing() {
    for incremental in [false, true] {
        let mut app = editor_app();
        let _ = app.refresh_item(1, ItemIntent::Edit, incremental);
        assert!(app.vault.editor.is_none() && app.vault.item.is_none());
        assert!(app.workspace.authenticator.configuration.is_empty());
        assert!(app.workspace.authenticator.activation.is_empty());
        let old_serial = app.serial;
        let _ = app.update(Message::Lock);
        app.finish_task(
            old_serial,
            Job::OpenItem(1, ItemIntent::Edit),
            Ok(reply(ResponsePayload::Item(item()), Some(&"a".repeat(64)))),
        );
        assert!(
            app.vault.editor.is_none()
                && app.vault.item.is_none()
                && app.connection.session.is_none()
        );
    }
}

fn account_app(duo: bool) -> App {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.vault.item.as_mut().unwrap().has_totp = true;
    app.vault.item.as_mut().unwrap().has_duo = duo;
    app.vault.items = vec![editor_summary(app.vault.item.as_ref().unwrap())];
    app.workspace.selected = Some(workflows::Choice {
        id: 1,
        label: "Example".into(),
    });
    app
}

fn pending_account_request() -> pm_service::types::DuoPushRequest {
    pm_service::types::DuoPushRequest {
        id: "synthetic-request".into(),
        application: "Synthetic app".into(),
        username: "alice".into(),
        location: "Test location".into(),
        summary: "Test login".into(),
        expires_at: jiff::Timestamp::now().as_second() as u64 + 300,
        code_digits: Some(3),
        unsupported: None,
        fingerprint: "synthetic-review".into(),
    }
}

#[test]
fn clicking_a_duo_account_fetches_once_and_never_enables_watching() {
    let mut app = account_app(true);
    let selected = app.vault.item.take().unwrap();
    let _ = app.complete(
        Job::Item,
        reply(ResponsePayload::Item(selected), Some(&"a".repeat(64))),
    );
    assert!(app.polling() && !app.busy());
    assert!(app.workspace.watch.duo_target().is_none());
    app.finish_task(
        app.serial,
        Job::Workflow(workflows::Action::Requests),
        Ok(reply(
            ResponsePayload::DuoRequests(vec![pending_account_request()]),
            Some(&"a".repeat(64)),
        )),
    );
    assert_eq!(app.workspace.duo_requests_for(&app).unwrap().len(), 1);
    let serial = app.serial;
    let now = Instant::now();
    for seconds in [5, 10, 30, 120] {
        app.connection.last_status = now + Duration::from_secs(seconds);
        let _ = app.update(Message::Tick(app.connection.last_status));
        assert_eq!(
            app.serial, serial,
            "account navigation must not start repeated polling"
        );
        assert!(app.workspace.watch.duo_target().is_none() && !app.polling());
    }
    app.workspace.authenticator.code = "123".into();
    let prepared = app
        .workspace
        .prepare(workflows::Action::Respond(0, true), &app)
        .unwrap();
    assert_eq!(prepared.revision, Some(3));
    assert_eq!(prepared.command.revision_target(), Some(&Target::Id(1)));
    assert!(
        matches!(&prepared.command, ServerCommand::Duo(pm_service::types::DuoCommand::Respond { request_id, fingerprint, .. })
        if request_id == "synthetic-request" && fingerprint == "synthetic-review")
    );
}

#[test]
fn switching_accounts_rejects_late_duo_results_and_keeps_watch_off() {
    let mut app = account_app(true);
    let selected = app.vault.item.take().unwrap();
    let _ = app.complete(
        Job::Item,
        reply(ResponsePayload::Item(selected), Some(&"a".repeat(64))),
    );
    let old_serial = app.serial;
    let mut other = item();
    other.id = 2;
    app.vault.items.push(editor_summary(&other));
    let _ = app.update(Message::Navigate(Navigate::Select(2)));
    let serial = app.serial;
    app.finish_task(
        old_serial,
        Job::Workflow(workflows::Action::Requests),
        Ok(reply(
            ResponsePayload::DuoRequests(vec![pending_account_request()]),
            Some(&"a".repeat(64)),
        )),
    );
    app.finish_task(
        serial,
        Job::Item,
        Ok(reply(ResponsePayload::Item(other), Some(&"a".repeat(64)))),
    );
    assert_eq!(app.vault.item.as_ref().unwrap().id, 2);
    assert_eq!(app.workspace.selected.as_ref().unwrap().id, 2);
    assert!(app.workspace.duo_requests_for(&app).is_none());
    assert!(app.workspace.watch.duo_target().is_none());
}

#[test]
fn returning_to_an_account_rebinds_requests_after_a_different_tools_selection() {
    let mut app = account_app(true);
    app.tab = Tab::Tools;
    app.workspace.selected = Some(workflows::Choice {
        id: 2,
        label: "Other account".into(),
    });
    let _ = app.update(Message::Tab(Tab::Vault));
    assert_eq!(app.workspace.selected.as_ref().unwrap().id, 1);
    assert_eq!(app.workspace.inflight_target().unwrap().choice.id, 1);
    assert!(app.polling() && app.workspace.watch.duo_target().is_none());
}

fn account_otp(counter: Option<u64>) -> ResponsePayload {
    ResponsePayload::Authenticator(pm_service::protocol::AuthenticatorResponse {
        code: "123456".into(),
        expires_in: counter.is_none().then_some(30),
        counter,
        mode: if counter.is_some() { "hotp" } else { "totp" }.into(),
    })
}

#[test]
fn account_otp_is_bound_to_its_account_and_hides_on_focus_loss_or_navigation() {
    let mut app = account_app(false);
    let _ = app.update(Message::Workflow(workflows::Event::Run(
        workflows::Action::ShowOtp(false),
    )));
    app.finish_task(
        app.serial,
        Job::Workflow(workflows::Action::ShowOtp(false)),
        Ok(reply(account_otp(None), Some(&"a".repeat(64)))),
    );
    assert!(app.workspace.otp_result_for(&app).is_some());
    app.workspace.selected.as_mut().unwrap().id = 2;
    assert!(app.workspace.otp_result_for(&app).is_none());
    app.workspace.selected.as_mut().unwrap().id = 1;
    let _ = app.update(Message::HideSecrets);
    assert!(app.workspace.otp_result_for(&app).is_none());
    let _ = app.update(Message::Workflow(workflows::Event::Run(
        workflows::Action::ShowOtp(false),
    )));
    let _ = app.update(Message::HideSecrets);
    app.finish_task(
        app.serial,
        Job::Workflow(workflows::Action::ShowOtp(false)),
        Ok(reply(account_otp(None), Some(&"a".repeat(64)))),
    );
    assert!(
        app.workspace.otp_result_for(&app).is_none(),
        "late replies must remain concealed"
    );
}

#[test]
fn account_hotp_keeps_its_code_and_details_while_refreshing_for_repeated_actions() {
    let mut app = account_app(false);
    for counter in 0..2 {
        let _ = app.update(Message::Workflow(workflows::Event::Run(
            workflows::Action::ShowOtp(false),
        )));
        app.finish_task(
            app.serial,
            Job::Workflow(workflows::Action::ShowOtp(false)),
            Ok(reply(account_otp(Some(counter)), Some(&"a".repeat(64)))),
        );
        assert!(app.busy() && app.vault.item.is_none());
        assert!(app.workspace.otp_result_for(&app).is_some());
        let mut refreshed = item();
        refreshed.has_totp = true;
        refreshed.revision = 4 + counter;
        app.finish_task(
            app.serial,
            Job::RefreshItem(1, ItemIntent::View),
            Ok(reply(
                ResponsePayload::ItemPage(pm_service::vault::ItemPage {
                    truncated: false,
                    cursor: None,
                    revision: 0,
                    facets: None,
                    items: vec![editor_summary(&refreshed)],
                    total: 1,
                }),
                Some(&"a".repeat(64)),
            )),
        );
        app.finish_task(
            app.serial,
            Job::OpenItem(1, ItemIntent::View),
            Ok(reply(
                ResponsePayload::Item(refreshed),
                Some(&"a".repeat(64)),
            )),
        );
        assert!(!app.busy() && app.vault.editor.is_none());
        assert_eq!(app.vault.item.as_ref().unwrap().id, 1);
        assert_eq!(
            app.workspace.otp_result_for(&app).unwrap().counter,
            Some(counter)
        );
        assert_eq!(
            app.workspace
                .prepare(workflows::Action::ShowOtp(false), &app)
                .unwrap()
                .revision,
            Some(4 + counter)
        );
    }
}

fn field_account() -> (App, FieldTarget) {
    let mut app = account_app(false);
    app.vault.item.as_mut().unwrap().fields = vec![
        pm_service::vault::ItemField {
            name: "Recovery code".into(),
            secret: true,
            value: None,
        },
        pm_service::vault::ItemField {
            name: "Region".into(),
            secret: false,
            value: Some("Test region".into()),
        },
        pm_service::vault::ItemField {
            name: "Second secret".into(),
            secret: true,
            value: None,
        },
    ];
    (
        app,
        FieldTarget {
            id: 1,
            revision: 3,
            index: 0,
        },
    )
}

#[test]
fn custom_field_actions_bind_the_clicked_account_field_and_revision() {
    let (mut app, target) = field_account();
    app.workspace.selected = Some(workflows::Choice {
        id: 2,
        label: "Other tools selection".into(),
    });
    app.conf.clipboard.timeout = 9;
    app.workspace.authenticator.otp_copy_timeout = "60".into();
    let (command, revision) = app.custom_field_command(target, true).unwrap();
    assert_eq!(revision, 3);
    assert!(
        matches!(command, ServerCommand::GetField { target: Target::Id(1), name, copy_timeout: Some(9) } if name == "Recovery code")
    );
    for invalid in [
        FieldTarget { id: 2, ..target },
        FieldTarget {
            revision: 4,
            ..target
        },
        FieldTarget {
            index: 99,
            ..target
        },
    ] {
        let serial = app.serial;
        let _ = app.update(Message::RevealField(invalid));
        assert_eq!(
            app.serial, serial,
            "stale field actions must not dispatch a request"
        );
        assert!(app.custom_field_command(invalid, true).is_err());
    }
}

#[test]
fn custom_field_reveal_only_shows_the_requested_secret_and_expires() {
    let (mut app, target) = field_account();
    app.vault.item.as_mut().unwrap().fields[2].value = Some("previously shown".into());
    let _ = app.update(Message::RevealField(target));
    assert!(app.request_state == RequestState::Revealing && app.busy());
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    assert!(app.vault.item.as_ref().unwrap().fields[2].value.is_none());
    app.finish_task(
        app.serial,
        Job::Field(target),
        Ok(reply(
            ResponsePayload::Secret("synthetic recovery code".into()),
            Some(&"a".repeat(64)),
        )),
    );
    let fields = &app.vault.item.as_ref().unwrap().fields;
    assert_eq!(
        fields[0].value.as_ref().unwrap().expose(),
        "synthetic recovery code"
    );
    assert_eq!(fields[1].value.as_ref().unwrap().expose(), "Test region");
    assert!(fields[2].value.is_none());
    let deadline = app.vault.reveal_until.unwrap();
    assert!(deadline <= Instant::now() + Duration::from_secs(15));
    let _ = app.update(Message::Tick(deadline + Duration::from_secs(1)));
    assert!(app.vault.item.as_ref().unwrap().fields[0].value.is_none());
    assert!(app.vault.item.as_ref().unwrap().fields[1].value.is_some());
}

#[test]
fn custom_field_reveals_cannot_reappear_after_focus_loss_or_account_changes() {
    let (mut app, target) = field_account();
    let _ = app.update(Message::RevealField(target));
    let old_serial = app.serial;
    let _ = app.update(Message::HideSecrets);
    assert!(app.serial > old_serial);
    app.finish_task(
        old_serial,
        Job::Field(target),
        Ok(reply(
            ResponsePayload::Secret("late synthetic secret".into()),
            Some(&"a".repeat(64)),
        )),
    );
    assert!(app.vault.item.as_ref().unwrap().fields[0].value.is_none());
    app.vault.item.as_mut().unwrap().id = 2;
    let _ = app.complete(
        Job::Field(target),
        reply(
            ResponsePayload::Secret("wrong account secret".into()),
            Some(&"a".repeat(64)),
        ),
    );
    assert!(app.vault.item.as_ref().unwrap().fields[0].value.is_none());
}

#[test]
fn custom_field_copy_reloads_timeout_and_never_reveals_the_value() {
    let (mut app, target) = field_account();
    app.conf.clipboard.timeout = 0;
    let _ = app.update(Message::CopyField(target));
    let serial = app.serial;
    let mut current = Config::default();
    current.clipboard.timeout = 12;
    app.finish_task(
        serial,
        Job::Reload(Then::CopyField(target)),
        Ok(Reply::Configuration(current)),
    );
    assert!(app.busy() && app.serial > serial);
    let (command, _) = app.custom_field_command(target, true).unwrap();
    assert!(matches!(
        command,
        ServerCommand::GetField {
            copy_timeout: Some(12),
            ..
        }
    ));
    app.finish_task(
        app.serial,
        Job::FieldCopy,
        Ok(reply(
            ResponsePayload::Message("Custom field copied to clipboard.".into()),
            Some(&"a".repeat(64)),
        )),
    );
    assert!(app.vault.item.as_ref().unwrap().fields[0].value.is_none());
    let mut disabled = app.conf.clone();
    disabled.clipboard.timeout = 0;
    let serial = app.serial;
    let _ = app.complete(
        Job::Reload(Then::CopyField(target)),
        Reply::Configuration(disabled),
    );
    assert_eq!(
        app.serial, serial,
        "zero timeout must block the copy before sending"
    );
    assert!(app.custom_field_command(target, true).is_err());
    assert!(app.custom_field_command(target, false).is_ok());
}

#[test]
fn hiding_the_last_custom_field_restores_the_primary_reveal_action() {
    let (mut app, target) = field_account();
    let _ = app.update(Message::RevealField(target));
    app.finish_task(
        app.serial,
        Job::Field(target),
        Ok(reply(
            ResponsePayload::Secret("synthetic secret".into()),
            Some(&"a".repeat(64)),
        )),
    );
    assert!(app.vault.reveal_until.is_some());
    let _ = app.update(Message::HideField(target));
    assert!(app.vault.item.as_ref().unwrap().fields[0].value.is_none());
    assert!(app.vault.reveal_until.is_none());
}

#[test]
fn review_hiding_secrets_cancels_otp_preflights_before_dispatch() {
    for (event, job) in [
        (
            workflows::Event::Toggle(workflows::Toggle::WatchOtp, true),
            Job::Reload(Then::WatchOtp),
        ),
        (
            workflows::Event::Run(workflows::Action::ShowOtp(true)),
            Job::Reload(Then::Workflow(workflows::Action::ShowOtp(true))),
        ),
    ] {
        let mut app = account_app(false);
        let _ = app.update(Message::Workflow(event));
        let preflight_serial = app.serial;
        assert!(app.busy());
        let _ = app.update(Message::HideSecrets);
        let hidden_serial = app.serial;
        app.finish_task(
            preflight_serial,
            job,
            Ok(Reply::Configuration(app.conf.clone())),
        );
        assert!(app.workspace.watch.otp_target().is_none());
        assert!(
            !app.busy() && !app.polling(),
            "a hidden preflight must not dispatch OTP work"
        );
        assert_eq!(app.serial, hidden_serial);
    }
}

fn incomplete_audit_reply(session: Option<String>) -> Reply {
    use pm_service::vault::{AuditLabel, AuditReport};
    let entry = AuditLabel {
        id: 1,
        name: "Synthetic account".into(),
        username: Some("alice".into()),
        password_changed: "2026-01-01".into(),
    };
    let report = AuditReport {
        total: 2,
        healthy: 0,
        score: 0,
        weak: vec![entry.clone()],
        reused: vec![],
        duplicates: vec![],
        stale: vec![entry.clone()],
        missing_totp: vec![],
        breached: vec![(entry.clone(), 42)],
        breach_error: Some("Synthetic breach service timeout".into()),
        unchecked: vec![entry],
    };
    let mut response = RpcResponse::new(ResponseCode::Failure, ResponsePayload::Audit(report));
    response.session_id = session;
    server_reply(response)
}

#[test]
fn review_incomplete_breach_checks_replace_old_reports_with_partial_findings() {
    let mut app = account_app(false);
    app.workspace.result = Some(ResponsePayload::Message("Previous report".into()));
    let _ = app.complete(
        Job::Workflow(workflows::Action::Audit),
        incomplete_audit_reply(app.connection.session.clone()),
    );
    let Some(ResponsePayload::Audit(report)) = &app.workspace.result else {
        panic!("the partial audit report must remain available");
    };
    assert_eq!(report.weak.len(), 1);
    assert_eq!(report.stale.len(), 1);
    assert_eq!(report.breached[0].1, 42);
    assert_eq!(report.unchecked.len(), 1);
    assert!(report.breach_error.is_some());
    assert!(app.notice.contains("incomplete"));
    assert!(app.notice.contains("Synthetic breach service timeout"));
    assert!(app.connection.session.is_some());
}

#[test]
fn review_incomplete_audits_from_other_sessions_clear_previous_results() {
    for session in [Some("b".repeat(64)), None] {
        let mut app = account_app(false);
        app.workspace.result = Some(ResponsePayload::Message("Previous report".into()));
        let _ = app.complete(
            Job::Workflow(workflows::Action::Audit),
            incomplete_audit_reply(session),
        );
        assert!(app.workspace.result.is_none());
        assert!(app.vault.item.is_none() && app.vault.items.is_empty());
        assert!(app.connection.session.is_none());
    }
}

#[test]
fn compact_search_preserves_a_dirty_draft_until_discard_is_confirmed() {
    let mut app = unlocked();
    app.ui.width = 600.0;
    app.vault.editor.as_mut().unwrap().dirty = true;
    let _ = app.update(Message::FocusSearch);
    assert!(app.vault.editor.is_some());
    assert!(matches!(app.vault.editor.deferred(), Some(Navigate::Close)));
    let _ = app.update(Message::KeepEditing);
    assert!(app.vault.editor.is_some());
    assert!(app.vault.editor.deferred().is_none());
}

#[test]
fn closing_advanced_unlock_clears_the_hidden_key_override() {
    let mut app = app();
    app.ui.unlock_advanced = true;
    app.connection.key_path = "/tmp/demo.key".into();
    app.connection.master = "password still being entered".into();
    let _ = app.update(Message::Disclosure(presentation::Disclosure::Unlock));
    assert!(!app.ui.unlock_advanced);
    assert!(app.connection.key_path.is_empty());
    assert_eq!(
        app.connection.master.expose(),
        "password still being entered"
    );
}

#[test]
fn save_shortcut_routes_to_settings_and_preserves_the_item_draft() {
    let mut app = unlocked();
    app.tab = Tab::Settings;
    app.settings.edit(SettingsField::Length, "0".into());
    let _ = app.update(Message::Save);
    assert!(!app.busy());
    assert!(app.ui.notice_error);
    assert!(app.notice.contains("length"));
    assert!(app.vault.editor.is_some());
}

#[test]
fn new_item_shortcut_opens_the_editor_from_other_tabs() {
    let mut app = unlocked();
    app.tab = Tab::Generator;
    let _ = app.update(Message::Navigate(Navigate::New));
    assert_eq!(app.tab, Tab::Vault);
    assert!(app.vault.editor.as_ref().unwrap().id.is_none());
}

#[test]
fn weak_master_passwords_are_rejected_locally_without_clearing_the_form() {
    let mut app = app();
    app.connection.creating = true;
    let _ = app.update(Message::Master("aaaaaaaaaaaaaa".into()));
    app.connection.confirmation = app.connection.master.clone();
    assert!(app.ui.master_error.is_some());
    let _ = app.update(Message::Create);
    assert!(!app.busy());
    assert!(app.ui.notice_error);
    assert_eq!(app.connection.master.expose(), "aaaaaaaaaaaaaa");
    assert_eq!(app.connection.confirmation, app.connection.master);
}

fn pending_gui_creation() -> App {
    let mut app = app();
    app.connection.running = true;
    app.connection.creating = true;
    app.connection.vaults = vec!["existing.enc".into()];
    app.ui.vault_name = "Work".into();
    app.connection.master = "cobalt-raindrop-otter-galaxy-742".into();
    app.connection.confirmation = app.connection.master.clone();
    let _ = app.update(Message::Create);
    assert!(app.connection.creation.is_some());
    assert!(app.connection.master.is_empty() && app.connection.confirmation.is_empty());
    app
}

#[test]
fn gui_creation_opens_exactly_the_file_the_server_named() {
    let mut app = pending_gui_creation();
    app.finish_task(
        app.serial,
        Job::Create,
        Ok(reply(
            ResponsePayload::Vault(pm_service::protocol::VaultReference {
                vault_file: "new.enc".into(),
            }),
            None,
        )),
    );
    assert_eq!(app.connection.vault.as_deref(), Some("new.enc"));
    assert!(app.connection.creation.is_none());
    assert!(!app.connection.creating);
    assert_eq!(app.notice, "Opening your new vault…");
    // The exact-file unlock is queued; no test task is driven.
    assert!(matches!(
        app.request_state,
        RequestState::Busy {
            job: Job::Unlock,
            ..
        }
    ));
}

#[test]
fn a_creation_reply_without_a_file_never_guesses_which_vault_to_open() {
    let mut app = pending_gui_creation();
    app.connection.vault = Some("existing.enc".into());
    app.finish_task(
        app.serial,
        Job::Create,
        Ok(reply(
            ResponsePayload::Message("Vault created".into()),
            None,
        )),
    );
    assert!(
        app.connection.creation.is_none(),
        "the credentials are dropped"
    );
    assert!(!app.busy(), "nothing is opened");
    assert!(app.notice.contains("Select"));
    // A later status listing a new file does not select or open it.
    app.request_state = RequestState::Idle;
    let serial = app.serial;
    let _ = app.complete(
        Job::Status,
        Reply::Server {
            response: Box::new(RpcResponse::success(ResponsePayload::Status(
                ServerStatus::new(true, None),
            ))),
            vaults: vec!["existing.enc".into(), "new.enc".into()],
            pending: vec![],
        },
    );
    assert_eq!(app.connection.vault.as_deref(), Some("existing.enc"));
    assert_eq!(app.serial, serial);
}

#[test]
fn explicit_lock_drops_the_creation_credential_before_late_replies() {
    let mut app = pending_gui_creation();
    let serial = app.serial;
    let _ = app.update(Message::Lock);
    assert!(app.connection.creation.is_none());
    app.finish_task(
        serial,
        Job::Create,
        Ok(reply(
            ResponsePayload::Vault(pm_service::protocol::VaultReference {
                vault_file: "new.enc".into(),
            }),
            None,
        )),
    );
    assert!(app.connection.creation.is_none());
    assert!(app.connection.session.is_none());
    assert_ne!(app.connection.vault.as_deref(), Some("new.enc"));
}

#[test]
fn edit_shortcut_cannot_replace_an_unsaved_draft() {
    let mut app = unlocked();
    let _ = app.update(Message::Name("Unsaved name".into()));
    let _ = app.update(Message::Edit);
    assert_eq!(app.vault.editor.as_ref().unwrap().name, "Unsaved name");
}

#[test]
fn username_copy_checks_timeout_and_the_selected_revision() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.conf.clipboard.timeout = 0;
    let serial = app.serial;
    let _ = app.fetch_username();
    assert_eq!(app.serial, serial);
    assert!(app.ui.notice_error);
    app.conf.clipboard.timeout = 15;
    let _ = app.fetch_username();
    let serial = app.serial;
    let mut changed = item();
    changed.revision += 1;
    app.finish_task(
        serial,
        Job::UsernameValue,
        Ok(reply(ResponsePayload::Item(changed), Some(&"a".repeat(64)))),
    );
    assert_eq!(app.serial, serial); // No clipboard task for a stale revision.
    assert!(!app.busy());
}

#[test]
fn typed_fields_are_added_only_when_edited_and_preserve_other_hidden_fields() {
    let mut app = unlocked();
    app.vault
        .editor
        .as_mut()
        .unwrap()
        .fields
        .push(model::FieldDraft {
            name: "Existing token".into(),
            original_name: Some("Existing token".into()),
            secret: true,
            hidden: true,
            ..Default::default()
        });
    let _ = app.update(Message::TemplateValue("Security code", true, "123".into()));
    let ServerCommand::Update(update) = app.vault.editor.as_ref().unwrap().command().unwrap()
    else {
        panic!()
    };
    assert_eq!(update.set_fields.len(), 1);
    assert_eq!(update.set_fields[0].name, "Security code");
    assert!(update.set_fields[0].secret);
    assert_eq!(update.set_fields[0].value.expose(), "123");
    assert!(update.remove_fields.is_empty());
}

#[test]
fn duplicate_vault_names_remain_distinguishable_without_showing_filenames() {
    let mut app = app();
    app.connection.vaults = vec!["one.enc".into(), "two.enc".into()];
    app.names.0.insert("one.enc".into(), "Work".into());
    app.names.0.insert("two.enc".into(), "Work".into());
    let choices = app.vault_choices();
    assert_ne!(choices[0].label, choices[1].label);
    assert!(choices.iter().all(|choice| !choice.label.contains(".enc")));
}

#[test]
fn a_pending_change_discovered_after_creation_prevents_automatic_unlock() {
    let mut app = pending_gui_creation();
    app.finish_task(
        app.serial,
        Job::Create,
        Ok(Reply::Server {
            response: Box::new(RpcResponse::success(ResponsePayload::Vault(
                pm_service::protocol::VaultReference {
                    vault_file: "new.enc".into(),
                },
            ))),
            vaults: vec!["existing.enc".into(), "new.enc".into()],
            pending: vec!["f".repeat(32)],
        }),
    );
    assert!(app.recovery.id().is_some());
    assert!(app.connection.creation.is_none());
    assert_eq!(app.connection.vault.as_deref(), Some("new.enc"));
    assert!(!app.busy(), "the new vault is selected, not unlocked");
}

#[test]
fn the_header_vault_name_survives_its_unlock_but_never_an_external_session_switch() {
    let mut app = app();
    app.connection.running = true;
    app.connection.vault = Some("personal.enc".into());
    let session = "a".repeat(64);
    let _ = app.complete(
        Job::Unlock,
        reply(ResponsePayload::Message("Unlocked".into()), Some(&session)),
    );
    let _ = app.complete(
        Job::Status,
        reply(
            ResponsePayload::Status(ServerStatus::new(false, None)),
            Some(&session),
        ),
    );
    assert_eq!(
        app.vault.active_vault.as_ref().map(|(id, _)| id.as_str()),
        Some("personal.enc")
    );
    let _ = app.complete(
        Job::Status,
        reply(
            ResponsePayload::Status(ServerStatus::new(false, None)),
            Some(&"b".repeat(64)),
        ),
    );
    assert!(app.vault.active_vault.is_none());
}

#[test]
fn saved_edits_reopen_the_current_revision_without_clearing_filters() {
    let mut app = unlocked();
    app.vault.kind = Some(ItemKind::Login);
    let _ = app.complete(
        Job::Save,
        reply(
            ResponsePayload::Message("Item updated.".into()),
            Some(&"a".repeat(64)),
        ),
    );
    assert!(app.vault.editor.is_none());
    assert_eq!(app.vault.query, "query");
    assert_eq!(app.vault.kind, Some(ItemKind::Login));
    assert!(app.busy());
    let mut updated = item();
    updated.revision += 1;
    let _ = app.complete(
        Job::RefreshItem(updated.id, ItemIntent::View),
        reply(
            ResponsePayload::ItemPage(pm_service::vault::ItemPage {
                truncated: false,
                cursor: None,
                revision: 0,
                facets: None,
                items: vec![editor_summary(&updated)],
                total: 1,
            }),
            Some(&"a".repeat(64)),
        ),
    );
    let _ = app.complete(
        Job::OpenItem(updated.id, ItemIntent::View),
        reply(
            ResponsePayload::Item(updated.clone()),
            Some(&"a".repeat(64)),
        ),
    );
    assert_eq!(app.vault.item.as_ref().unwrap().revision, updated.revision);
    assert!(app.vault.editor.is_none());
}

#[test]
fn new_save_selects_only_a_unique_new_matching_item() {
    for ambiguous in [false, true] {
        let mut app = unlocked();
        app.vault.items = vec![editor_summary(&item())];
        app.vault.editor.as_mut().unwrap().id = None;
        let _ = app.complete(
            Job::Save,
            reply(
                ResponsePayload::Message("Item added.".into()),
                Some(&"a".repeat(64)),
            ),
        );
        assert!(
            app.vault.editor.is_none(),
            "saved passwords must be dropped before listing"
        );
        assert!(app.busy(), "the list reloads to find the new item");
        let mut added = item();
        added.id = 2;
        let mut rows = vec![editor_summary(&item()), editor_summary(&added)];
        if ambiguous {
            let mut other = added.clone();
            other.id = 3;
            rows.push(editor_summary(&other));
        }
        app.request_state = RequestState::Idle;
        // The Save completion describes the new item in the list request.
        let saved = presentation::SavedItem {
            name: item().name,
            kind: item().kind,
            previous_ids: [item().id].into(),
        };
        let _ = app.complete(
            Job::SavedList,
            Reply::Saved {
                reply: Box::new(reply(
                    ResponsePayload::ItemPage(pm_service::vault::ItemPage {
                        truncated: false,
                        cursor: None,
                        revision: 0,
                        facets: None,
                        total: rows.len(),
                        items: rows,
                    }),
                    Some(&"a".repeat(64)),
                )),
                saved,
            },
        );
        assert_eq!(
            app.busy(),
            !ambiguous,
            "ambiguous additions must never be guessed"
        );
        if !ambiguous {
            let _ = app.complete(
                Job::OpenItem(2, ItemIntent::View),
                reply(ResponsePayload::Item(added), Some(&"a".repeat(64))),
            );
            assert_eq!(app.vault.item.as_ref().unwrap().id, 2);
        } else {
            assert!(app.vault.item.is_none());
        }
    }
}

#[test]
fn generated_results_have_completion_feedback_and_expire_without_losing_options() {
    let mut app = app();
    app.tab = Tab::Generator;
    app.conf.genpass.copy = false;
    let _ = app.generate();
    assert!(!app.generation.value.is_empty());
    assert!(app.notice.starts_with("New secret ready."));
    let length = app.generation.length.clone();
    let deadline = app.generation.value.deadline().unwrap();
    let _ = app.update(Message::Tick(deadline + Duration::from_secs(1)));
    assert!(app.generation.value.is_empty());
    assert_eq!(app.generation.length, length);
}

#[test]
fn successful_restore_and_purge_clear_only_the_resolved_undo_action() {
    use workflows::Action;
    for (action, cleared) in [
        (Action::RestoreTrash(1), true),
        (Action::RestoreTrash(2), false),
        (Action::Purge(Some(1)), true),
        (Action::Purge(Some(2)), false),
        (Action::Purge(None), true),
    ] {
        let mut app = unlocked();
        app.vault.editor = Editor::Closed;
        app.vault.undo_trash = Some((1, app.connection.session.clone().unwrap()));
        let session = app.connection.session.clone();
        let _ = app.complete(
            Job::Workflow(action),
            reply(
                ResponsePayload::Message("Completed".into()),
                session.as_deref(),
            ),
        );
        assert_eq!(app.vault.undo_trash.is_none(), cleared, "{action:?}");
    }
}

#[test]
fn failed_restore_retains_undo_but_navigation_removes_it() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.vault.undo_trash = Some((1, app.connection.session.clone().unwrap()));
    let mut response = reply(
        ResponsePayload::Message("Could not restore".into()),
        app.connection.session.as_deref(),
    );
    if let Reply::Server { response, .. } = &mut response {
        response.code = ResponseCode::Failure as i32;
    }
    let _ = app.complete(Job::Workflow(workflows::Action::RestoreTrash(1)), response);
    assert!(app.vault.undo_trash.is_some());
    app.request_state = RequestState::Idle;
    let _ = app.update(Message::Tab(Tab::Generator));
    assert!(app.vault.undo_trash.is_none());
    app.vault.undo_trash = Some((1, app.connection.session.clone().unwrap()));
    let _ = app.update(Message::OpenTools(workflows::Section::Trash));
    assert!(app.vault.undo_trash.is_none());
}

#[test]
fn loading_trash_invalidates_undo_when_another_client_has_restored_the_item() {
    let mut app = unlocked();
    app.vault.undo_trash = Some((1, app.connection.session.clone().unwrap()));
    let session = app.connection.session.clone();
    let _ = app.complete(
        Job::Workflow(workflows::Action::Trash),
        reply(
            ResponsePayload::Trash(pm_service::vault::TrashPage { trash: vec![] }),
            session.as_deref(),
        ),
    );
    assert!(app.vault.undo_trash.is_none());
}

#[test]
fn editor_visibility_is_temporary_and_does_not_reveal_a_stored_password() {
    let mut app = unlocked();
    let _ = app.update(Message::Password("new draft secret".into()));
    let _ = app.update(Message::ShowEditorSecret(true));
    assert!(app.ui.editor_show_secret);
    let _ = app.update(Message::HideSecrets);
    assert!(!app.ui.editor_show_secret);
    assert_eq!(
        app.vault.editor.as_ref().unwrap().password.expose(),
        "new draft secret"
    );
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    let _ = app.update(Message::ShowEditorSecret(true));
    let _ = app.update(Message::ReplacePassword(false));
    assert!(!app.ui.editor_show_secret);
    assert!(app.vault.editor.as_ref().unwrap().password.is_empty());
    let _ = app.update(Message::ReplacePassword(true));
    let _ = app.update(Message::ShowEditorSecret(true));
    let session = app.connection.session.clone();
    let _ = app.complete(
        Job::Save,
        reply(
            ResponsePayload::Message("Item saved".into()),
            session.as_deref(),
        ),
    );
    assert!(!app.ui.editor_show_secret);
}

#[test]
fn cloud_revision_refresh_preserves_drafts_and_reloads_closed_editors() {
    for (label, editing) in [("open draft", true), ("no editor", false)] {
        let mut app = unlocked();
        app.vault_revision = Some(2);
        if editing {
            let draft = app.vault.editor.as_mut().unwrap();
            draft.dirty = true;
            draft.name = "Unsaved local draft".into();
        } else {
            app.vault.editor = Editor::Closed;
        }
        let mut status = ServerStatus::new(false, None);
        status.vault_revision = Some(3);
        let session = "a".repeat(64);
        let _ = app.complete(
            Job::Status,
            reply(ResponsePayload::Status(status), Some(&session)),
        );
        if editing {
            assert_eq!(
                app.vault.editor.as_ref().unwrap().name,
                "Unsaved local draft",
                "{label}"
            );
            assert!(app.notice.contains("draft is preserved"), "{label}");
            assert!(!app.busy(), "{label}");
        } else {
            assert!(app.busy(), "{label}");
            assert!(app.vault.item.is_none(), "{label}");
        }
    }
}

#[test]
fn revision_conflicts_keep_masked_drafts_and_require_review_before_reapply() {
    let mut app = unlocked();
    app.vault.editor.as_mut().unwrap().name = "My unsaved name".into();
    app.vault.editor.as_mut().unwrap().dirty = true;
    let mut response = RpcResponse::success(ResponsePayload::Message("Item changed".into()));
    response.code = ResponseCode::Conflict as i32;
    response.session_id = app.connection.session.clone();
    let _ = app.complete(Job::Save, server_reply(response));
    assert!(app.vault.editor.conflicted());
    assert_eq!(app.vault.editor.as_ref().unwrap().name, "My unsaved name");
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    let old_revision = app.vault.editor.as_ref().unwrap().revision;
    let _ = app.save_item(Job::Save);
    assert_eq!(app.vault.editor.as_ref().unwrap().revision, old_revision);
    let mut latest = item();
    latest.revision = 4;
    latest.username = Some("Other client username".into());
    let session = app.connection.session.clone();
    let _ = app.complete(
        Job::ConflictReview,
        reply(ResponsePayload::Item(latest), session.as_deref()),
    );
    let _ = app.update(Message::ReapplyConflict);
    assert!(!app.vault.editor.conflicted());
    let draft = app.vault.editor.as_ref().unwrap();
    assert_eq!(draft.name, "My unsaved name");
    assert_eq!(draft.username, "Other client username");
    assert_eq!(draft.revision, Some(4));
    assert!(draft.dirty);
}

/// A saturated key-derivation budget is resource contention, not a changed
/// session: the vault stays open, the draft and the pending passkey
/// confirmation are kept, and the message says to retry.
#[test]
fn a_busy_reply_keeps_the_session_draft_and_pending_passkey_confirmation() {
    let mut app = unlocked();
    app.vault.editor.as_mut().unwrap().name = "My unsaved name".into();
    app.vault.editor.as_mut().unwrap().dirty = true;
    let mut status = ServerStatus::new(false, None);
    status.passkey_requests = vec![pm_service::protocol::PasskeyRequest {
        id: "1a2b3c4d5e6f".into(),
        site: "https://login.example.com".into(),
    }];
    let _ = app.complete(Job::Status, unlocked_status(status));
    let session = app.connection.session.clone();
    assert!(session.is_some());
    let mut response = RpcResponse::message(
        ResponseCode::Busy,
        "too many unlock attempts are running; try again shortly",
    );
    response.session_id = session.clone();
    let _ = app.complete(Job::PasskeyDecision, server_reply(response));
    assert_eq!(app.connection.session, session, "the session is kept");
    assert!(app.vault.item.is_some());
    assert_eq!(app.vault.editor.as_ref().unwrap().name, "My unsaved name");
    assert!(!app.vault.editor.conflicted());
    assert_eq!(
        app.ui.passkey_requests.len(),
        1,
        "the confirmation is pending"
    );
    assert!(app.notice.contains("try again shortly"), "{}", app.notice);
    assert!(!app.notice.contains("session changed"), "{}", app.notice);
}

#[test]
fn conflict_from_another_session_erases_draft_instead_of_reusing_it() {
    let mut app = unlocked();
    let mut response = RpcResponse::success(ResponsePayload::Message("Changed".into()));
    response.code = ResponseCode::Conflict as i32;
    response.session_id = Some("other-session".into());
    let _ = app.complete(Job::Save, server_reply(response));
    assert!(app.vault.editor.is_none());
    assert!(app.vault.editor.latest().is_none());
    assert!(!app.vault.editor.conflicted());
}

#[test]
fn generator_transfer_preserves_draft_fields_and_works_without_clipboard() {
    let mut app = unlocked();
    app.request_state = RequestState::Idle;
    app.conf.clipboard.timeout = 0;
    app.tab = Tab::Generator;
    app.generation.value = "exact-generated-value".into();
    let name = app.vault.editor.as_ref().unwrap().name.clone();
    let _ = app.update(Message::UseGenerated);
    assert!(app.ui.transfer_generated);
    let _ = app.update(Message::ConfirmGenerated);
    assert_eq!(app.tab, Tab::Vault);
    let draft = app.vault.editor.as_ref().unwrap();
    assert_eq!(draft.name, name);
    assert_eq!(draft.password.expose(), "exact-generated-value");
    assert!(draft.replace_password && draft.dirty);
    assert!(!app.ui.editor_show_secret);
}

#[test]
fn generated_transfer_never_reuses_expired_or_other_session_values() {
    let mut app = unlocked();
    app.request_state = RequestState::Idle;
    app.tab = Tab::Generator;
    let _ = app.update(Message::UseGenerated);
    app.clear_vault();
    let _ = app.update(Message::ConfirmGenerated);
    assert!(app.vault.editor.is_none());
    assert!(!app.ui.transfer_generated);
}

#[test]
fn window_close_requires_a_discard_decision_for_unsaved_work() {
    let mut app = unlocked();
    app.request_state = RequestState::Idle;
    app.vault.editor.as_mut().unwrap().dirty = true;
    let id = iced::window::Id::unique();
    let _ = app.update(Message::CloseRequested(id));
    assert_eq!(app.ui.close, presentation::CloseFlow::ConfirmDiscard(id));
    assert!(app.vault.editor.is_some());
    assert!(app.vault.item.as_ref().unwrap().password.is_none());
    let _ = app.update(Message::CancelClose);
    assert_eq!(app.ui.close, presentation::CloseFlow::Open);
    assert!(app.vault.editor.is_some());
}

#[test]
fn saved_default_changes_do_not_retarget_the_active_vault() {
    let mut app = unlocked();
    app.connection.vault = Some("active.enc".into());
    app.vault.active_vault = Some(("active.enc".into(), app.connection.session.clone().unwrap()));
    let mut conf = app.conf.clone();
    conf.unlock.vault_id = Some("next-unlock.enc".into());
    let _ = app.complete(
        Job::Settings,
        Reply::Settings {
            conf,
            restart_required: false,
        },
    );
    assert_eq!(app.connection.vault.as_deref(), Some("active.enc"));
    assert_eq!(app.vault.active_vault.as_ref().unwrap().0, "active.enc");
    assert_eq!(app.conf.unlock.vault_id.as_deref(), Some("next-unlock.enc"));
}

#[test]
fn cloud_conflict_choices_are_explicit_and_cleared_on_lock() {
    use pm_service::cloud::{ConflictField, ConflictItem, ConflictReview, Side};
    let mut app = unlocked();
    app.cloud.review = Some(ConflictReview {
        token: "review-token".into(),
        items: vec![ConflictItem {
            id: 1,
            local: "Local item".into(),
            remote: "Cloud item".into(),
            fields: vec![
                ConflictField {
                    field: "name".into(),
                    local: "Local".into(),
                    remote: "Cloud".into(),
                },
                ConflictField {
                    field: "password".into(),
                    local: "Protected".into(),
                    remote: "Protected".into(),
                },
            ],
        }],
    });
    assert!(app.cloud.choices.is_empty());
    let _ = app.update(Message::CloudChooseAll(Side::Local));
    assert_eq!(app.cloud.choices.len(), 2);
    let _ = app.update(Message::CloudChoice(1, "password".into(), Side::Remote));
    assert_eq!(app.cloud.choices.len(), 2);
    assert_eq!(
        app.cloud
            .choices
            .iter()
            .find(|c| c.field == "password")
            .unwrap()
            .side,
        Side::Remote
    );
    let _ = app.view();
    app.vault.editor = Editor::new(Draft::from_item(&item()));
    app.vault.editor.as_mut().unwrap().dirty = true;
    let _ = app.update(Message::ResolveCloud);
    assert!(
        app.cloud.review.is_some(),
        "unsaved edits must survive resolution attempts"
    );
    app.clear_vault();
    assert!(app.cloud.review.is_none() && app.cloud.choices.is_empty());
}

#[test]
fn applying_cloud_resolution_discards_old_tool_results_and_confirmations() {
    let mut app = unlocked();
    app.vault.items = vec![editor_summary(&item())];
    app.workspace.selected = Some(workflows::Choice {
        id: 1,
        label: "Previous item".into(),
    });
    app.workspace.authenticator.configuration = "previous authenticator input".into();
    app.workspace.result = Some(ResponsePayload::Message("Previous report".into()));
    app.workspace.prepared = Some(
        app.workspace
            .prepare(workflows::Action::RemoveOtp, &app)
            .unwrap(),
    );
    let _ = app.complete(
        Job::CloudResolve,
        reply(
            ResponsePayload::Message("Resolution saved".into()),
            Some(&"a".repeat(64)),
        ),
    );
    assert!(app.workspace.prepared.is_none());
    assert!(app.workspace.selected.is_none());
    assert!(app.workspace.result.is_none());
    assert!(app.workspace.authenticator.configuration.is_empty());
    assert!(app.vault.item.is_none() && app.vault.editor.is_none());
}

#[test]
fn mutation_deltas_require_the_current_revision_and_save_without_a_full_list() {
    let mut app = account_app(false);
    app.vault_revision = Some(10);
    app.vault.items_revision = Some(10);
    let mut updated = app.vault.items[0].clone();
    updated.name = "Renamed account".into();
    updated.revision += 1;
    let changes = pm_service::vault::ItemChanges {
        base_revision: 9,
        revision: 11,
        items: vec![updated.clone()],
        removed: vec![],
    };
    assert!(!app.apply_item_changes(&changes));
    assert_ne!(app.vault.items[0].name, updated.name);
    let mut response = RpcResponse::success(ResponsePayload::Message("Saved".into()));
    response.session_id = app.connection.session.clone();
    response.changes = Some(pm_service::vault::ItemChanges {
        base_revision: 10,
        ..changes
    });
    let _ = app.complete(
        Job::Save,
        Reply::Server {
            response: Box::new(response),
            vaults: vec![],
            pending: vec![],
        },
    );
    assert_eq!(app.vault.items[0].name, updated.name);
    assert_eq!(app.vault_revision, Some(11));
    assert!(app.busy(), "fetch the changed item's details directly");
}

#[test]
fn newer_status_cannot_make_an_old_item_list_eligible_for_deltas() {
    let mut app = account_app(false);
    app.vault_revision = Some(11);
    app.vault.items_revision = Some(10);
    let mut updated = app.vault.items[0].clone();
    updated.name = "Changed".into();
    assert!(!app.apply_item_changes(&pm_service::vault::ItemChanges {
        base_revision: 11,
        revision: 12,
        items: vec![updated],
        removed: vec![],
    }));
    assert_eq!(app.vault.items_revision, Some(10));
}

fn pushed(app: &App, status: ServerStatus, session: Option<&str>) -> Message {
    Message::StatusEvent(
        app.connection.endpoint,
        backend::StatusEvent::Record(Box::new(reply(ResponsePayload::Status(status), session))),
    )
}

#[test]
fn pushed_status_applies_without_requests_and_heartbeats_change_nothing() {
    let mut app = unlocked();
    app.request_state = RequestState::Idle;
    let session = "a".repeat(64);
    let serial = app.serial;

    // A pushed record is applied as a status reply, with no request.
    let _ = app.update(pushed(&app, ServerStatus::new(false, None), Some(&session)));
    assert!(app.connection.feed.subscribed());
    assert_eq!(
        app.serial, serial,
        "a pushed record sends no status request"
    );
    assert!(app.connection.status_record.is_some());
    assert_eq!(app.connection.session.as_deref(), Some(session.as_str()));

    // A heartbeat repeating the applied status is skipped.
    app.warning = Some("kept".into());
    let _ = app.update(pushed(&app, ServerStatus::new(false, None), Some(&session)));
    assert_eq!(app.warning.as_deref(), Some("kept"));
    assert_eq!(app.serial, serial);

    // While subscribed, the 2-second poll becomes a 30-second safety check.
    let started = app.connection.last_status;
    let _ = app.update(Message::Tick(started + Duration::from_secs(5)));
    assert_eq!(app.serial, serial);
    let _ = app.update(Message::Tick(started + Duration::from_secs(30)));
    assert!(app.polling());
    app.request_state = RequestState::Idle;

    // When the stream ends (or the server refuses it), polling resumes.
    let _ = app.update(Message::StatusEvent(
        app.connection.endpoint,
        backend::StatusEvent::Ended,
    ));
    assert!(!app.connection.feed.subscribed());
    let last = app.connection.last_status;
    let _ = app.update(Message::Tick(last + Duration::from_secs(2)));
    assert!(app.polling());
}

#[test]
fn status_pushed_during_an_operation_clears_an_ended_session_and_applies_after_it() {
    let mut app = unlocked();
    app.request_state = RequestState::Idle;
    app.vault.editor = Editor::Closed;
    let _ = app.update(Message::ToggleFavorite);
    assert!(app.busy());
    let serial = app.serial;
    // The vault locked elsewhere: the view clears at once, the request keeps running.
    let _ = app.update(pushed(&app, ServerStatus::new(true, None), None));
    assert!(app.connection.session.is_none());
    assert!(app.vault.item.is_none() && app.vault.query.is_empty());
    assert_eq!(app.serial, serial, "the request in flight keeps its reply");
    assert!(app.connection.feed.deferred());
    assert_eq!(app.tick_interval(), Duration::from_secs(1));
    // Status is requested as soon as the request finishes; its reply
    // replaces the held-back record.
    app.finish_task(
        serial,
        Job::Favorite(1),
        Err(Failure::from("synthetic".to_owned())),
    );
    assert!(app.polling());
    let status_serial = app.serial;
    app.finish_task(
        status_serial,
        Job::Status,
        Ok(reply(
            ResponsePayload::Status(ServerStatus::new(true, None)),
            None,
        )),
    );
    assert!(!app.connection.feed.deferred());
    assert!(app.connection.status_record.is_some());

    // A request that replaces the session itself is not interrupted.
    let mut app = unlocked();
    app.request_state = RequestState::busy(Job::Workflow(workflows::Action::Rekey), "Rekeying…");
    let _ = app.update(pushed(
        &app,
        ServerStatus::new(false, None),
        Some(&"b".repeat(64)),
    ));
    assert_eq!(app.connection.session, Some("a".repeat(64)));
    assert!(app.vault.item.is_some());
    assert!(app.connection.feed.deferred());
}

/// The status thread reads the operation journal when a record arrives. A
/// record pushed while a deletion commits can still list the deletion's
/// operation ID, which the request thread removes once the reply arrives.
/// Holding that record back and applying it after the deletion succeeded
/// would reopen the settled change for review and block every later write.
#[test]
fn a_record_pushed_during_an_operation_cannot_reopen_its_settled_change() {
    let mut app = account_app(false);
    app.request_state = RequestState::Idle;
    app.vault.items_revision = Some(4);
    app.connection.feed.subscribe();
    let _ = app.update(Message::ConfirmDelete);
    assert!(app.busy());
    let serial = app.serial;
    let session = app.connection.session.clone();

    // Pushed after the server committed, read before the journal was cleared.
    let id = "c".repeat(32);
    let mut record = RpcResponse::success(ResponsePayload::Status(ServerStatus::new(false, None)));
    record.session_id = session.clone();
    let _ = app.update(Message::StatusEvent(
        app.connection.endpoint,
        backend::StatusEvent::Record(Box::new(Reply::Server {
            response: Box::new(record),
            vaults: vec!["stale.vault".into()],
            pending: vec![id.clone()],
        })),
    ));
    assert!(app.connection.feed.deferred());

    // The deletion's reply: committed, journal entry already removed.
    let mut response = RpcResponse::success(ResponsePayload::Message("Deleted.".into()));
    response.session_id = session.clone();
    response.operation = Some(OperationReceipt {
        operation_id: id.clone(),
        state: OperationState::Committed,
        revision: Some(5),
    });
    response.changes = Some(pm_service::vault::ItemChanges {
        base_revision: 4,
        revision: 5,
        items: vec![],
        removed: vec![1],
    });
    app.finish_task(serial, Job::Delete, Ok(server_reply(response)));
    assert!(
        app.recovery.id().is_none(),
        "the settled deletion stays settled"
    );
    assert!(app.writes_allowed());
    assert!(
        app.connection.vaults.is_empty(),
        "the held-back vault list is not applied either"
    );
    // Fresh status is requested instead; its reply carries the current journal.
    assert!(app.polling() && app.connection.feed.deferred());
    app.finish_task(
        app.serial,
        Job::Status,
        Ok(reply(
            ResponsePayload::Status(ServerStatus::new(false, None)),
            session.as_deref(),
        )),
    );
    assert!(!app.connection.feed.deferred());
    assert!(app.recovery.id().is_none());
}

#[test]
fn pushed_status_from_an_older_endpoint_is_ignored() {
    let mut app = app();
    app.connection.running = true;
    let old = app.connection.endpoint;
    app.service_stopped();
    app.connection.running = true;
    app.request_state = RequestState::Idle;
    assert_ne!(app.connection.endpoint, old);
    let _ = app.update(Message::StatusEvent(
        old,
        backend::StatusEvent::Record(Box::new(reply(
            ResponsePayload::Status(ServerStatus::new(false, None)),
            Some(&"a".repeat(64)),
        ))),
    ));
    assert!(app.connection.session.is_none());
    assert!(!app.connection.feed.subscribed());
}

#[test]
fn idle_ticks_follow_the_status_cadence_and_ignore_status_requests() {
    let mut app = unlocked();
    app.generation.value.clear();
    app.request_state = RequestState::Idle;
    assert_eq!(app.tick_interval(), STATUS_INTERVAL);
    // A status request in flight replies with a message; it must not swap timers.
    app.request_state = RequestState::Polling;
    assert_eq!(app.tick_interval(), STATUS_INTERVAL);
    app.connection.feed.subscribe();
    assert_eq!(app.tick_interval(), SUBSCRIBED_STATUS_INTERVAL);
    app.request_state = RequestState::Idle;
    assert_eq!(app.tick_interval(), SUBSCRIBED_STATUS_INTERVAL);

    // A record pushed during another request is applied on the next second.
    app.connection.feed.defer();
    assert_eq!(app.tick_interval(), Duration::from_secs(1));
    app.connection.feed.settle();
    app.request_state = RequestState::busy(Job::Save, "Testing…");
    assert_eq!(app.tick_interval(), Duration::from_secs(1));
    app.request_state = RequestState::Idle;
    app.generation.value = "expires without a countdown".into();
    assert_eq!(app.tick_interval(), SUBSCRIBED_STATUS_INTERVAL);
}

#[test]
fn strength_is_scored_when_the_secret_changes_not_when_drawn() {
    let mut app = unlocked();
    assert_eq!(app.vault.editor.as_ref().unwrap().password_strength, None);
    let _ = app.update(Message::Password("correct horse battery staple 42!".into()));
    let draft = app.vault.editor.as_ref().unwrap();
    assert_eq!(
        draft.password_strength,
        Some(pm_service::password::strength_rating(
            "correct horse battery staple 42!"
        ))
    );
    let _ = app.update(Message::ReplacePassword(false));
    assert_eq!(app.vault.editor.as_ref().unwrap().password_strength, None);
    let _ = app.update(Message::Password("a".into()));
    assert_eq!(
        app.vault.editor.as_ref().unwrap().password_strength,
        Some((0, "Very weak"))
    );

    let generated = GeneratedSecret::from("generated-secret");
    assert_eq!(
        generated.strength(),
        Some(pm_service::password::strength_rating("generated-secret"))
    );
    assert_eq!(GeneratedSecret::default().strength(), None);
}

#[test]
fn attachment_removal_needs_confirmation_and_stale_picks_are_ignored() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    let mut detail = item();
    detail.attachments = vec![pm_service::vault::AttachmentInfo {
        name: "codes.pdf".into(),
        size: 2048,
        added: String::new(),
    }];
    app.vault.item = Some(detail);
    let _ = app.update(Message::RemoveAttachment(0));
    assert_eq!(
        app.vault
            .remove_attachment
            .as_ref()
            .map(|removal| removal.name.as_str()),
        Some("codes.pdf")
    );
    assert!(!app.busy(), "the first click only asks for confirmation");
    let _ = app.update(Message::CancelRemoveAttachment);
    assert!(app.vault.remove_attachment.is_none());
    let _ = app.update(Message::RemoveAttachment(0));
    let _ = app.update(Message::ConfirmRemoveAttachment);
    assert!(app.busy());
    assert!(app.vault.remove_attachment.is_none());

    // A chooser result for an item that is no longer open sends nothing.
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    let _ = app.attachment_picked(99, None, "/tmp/file".into());
    assert!(!app.busy());
    let _ = app.attachment_picked(1, Some(5), "/tmp/out".into());
    assert!(!app.busy(), "an unknown attachment index is ignored");
    let _ = app.attachment_picked(1, None, "/tmp/file".into());
    assert!(app.busy());
}

#[test]
fn favorite_toggle_sends_a_request_without_opening_the_editor() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    let _ = app.update(Message::ToggleFavorite);
    assert!(app.busy());
    assert!(app.vault.editor.is_none());
}

#[test]
fn tag_and_favorite_filters_narrow_the_item_list() {
    let mut app = unlocked();
    let tagged = |id: usize, tags: &[&str], favorite: bool| ItemSummary {
        tags: tags.iter().map(|t| (*t).into()).collect(),
        favorite,
        ..summary(id)
    };
    app.vault.query.clear();
    app.replace_items(vec![
        tagged(1, &["Work"], true),
        tagged(2, &["work", "Home"], false),
        tagged(3, &[], false),
    ]);
    assert_eq!(app.matching_items().len(), 3);
    let _ = app.update(Message::FilterTag(Some("WORK".into())));
    assert_eq!(*app.matching_items(), vec![0, 1]);
    let _ = app.update(Message::FilterFavorites(true));
    assert_eq!(*app.matching_items(), vec![0]);
    let _ = app.update(Message::FilterTag(None));
    let _ = app.update(Message::FilterFavorites(false));
    let _ = app.update(Message::Search("home".into()));
    assert_eq!(*app.matching_items(), vec![1], "search matches tags");

    // One action clears every filter, including tags and favorites.
    let _ = app.update(Message::FilterTag(Some("Work".into())));
    let _ = app.update(Message::FilterFavorites(true));
    let _ = app.update(Message::FilterKind(Some(ItemKind::Wifi)));
    assert!(app.matching_items().is_empty());
    let _ = app.update(Message::ClearFilters);
    assert_eq!(app.matching_items().len(), 3);
    assert!(app.vault.query.is_empty() && app.vault.tag.is_none() && !app.vault.favorites_only);

    // Arrow keys select the first item, then move along the list.
    app.vault.item = None;
    app.vault.editor = Editor::Closed;
    let _ = app.update(Message::SelectAdjacent(true));
    assert!(app.busy(), "selecting an item requests its details");
}

#[test]
fn adjacent_selection_follows_list_order_and_stops_at_the_ends() {
    let mut app = unlocked();
    app.vault.query.clear();
    app.replace_items(vec![summary(1), summary(2), summary(3)]);
    app.vault.item = None;
    assert_eq!(app.adjacent_item(true), Some(1));
    assert_eq!(app.adjacent_item(false), Some(3));
    app.ui.sort = presentation::ItemSort::NameReversed;
    assert_eq!(
        app.adjacent_item(true),
        Some(3),
        "reversed lists start from the end"
    );
}

#[test]
fn closing_an_unlocked_window_asks_whether_to_lock() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    let id = iced::window::Id::unique();
    let _ = app.request_close(id);
    assert_eq!(app.ui.close, presentation::CloseFlow::ChooseLock(id));
    let _ = app.update(Message::CloseWindow(true));
    assert_eq!(app.ui.close, presentation::CloseFlow::Locking(id));
    assert!(app.busy(), "locking runs before the window closes");

    let mut keep = unlocked();
    keep.vault.editor = Editor::Closed;
    keep.conf.desktop.close_action = pm_service::config::CloseAction::KeepUnlocked;
    let _ = keep.request_close(id);
    assert_eq!(keep.ui.close, presentation::CloseFlow::Open);
    assert!(!keep.busy());
}

/// A status reply for the unlocked session the tests use.
fn unlocked_status(status: ServerStatus) -> Reply {
    reply(ResponsePayload::Status(status), Some(&"a".repeat(64)))
}

#[test]
fn ssh_requests_from_status_can_be_answered_from_the_desktop() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    let mut status = ServerStatus::new(false, None);
    status.ssh_requests = vec![pm_service::protocol::SshRequest {
        id: "1a2b3c4d5e6f".into(),
        key: "Production".into(),
        host: "git.example.com (SHA256:abc)".into(),
    }];
    let _ = app.complete(Job::Status, unlocked_status(status));
    assert_eq!(app.ui.ssh_requests.len(), 1);
    let _ = app.update(Message::SshDecision("1a2b3c4d5e6f".into(), true));
    assert!(app.busy());
    let _ = app.complete(Job::Status, unlocked_status(ServerStatus::new(false, None)));
    assert!(app.ui.ssh_requests.is_empty());
}

#[test]
fn a_format_upgrade_notice_stays_until_dismissed() {
    let mut app = unlocked();
    let mut response = RpcResponse::success(ResponsePayload::Message("Item updated.".into()));
    response.session_id = Some("a".repeat(64));
    response.notice = Some("This vault now uses features older versions cannot open.".into());
    let _ = app.complete(Job::Save, server_reply(response));
    assert!(
        app.ui
            .format_notice
            .as_deref()
            .is_some_and(|n| n.contains("older versions"))
    );
    let _ = app.update(Message::DismissFormatNotice);
    assert!(app.ui.format_notice.is_none());
}

#[test]
fn passkey_requests_are_confirmed_in_the_desktop_without_keeping_the_secret() {
    let waiting = || {
        let mut app = unlocked();
        app.vault.editor = Editor::Closed;
        let mut status = ServerStatus::new(false, None);
        status.passkey_pin = true;
        status.passkey_requests = vec![pm_service::protocol::PasskeyRequest {
            id: "1a2b3c4d5e6f".into(),
            site: "https://login.example.com".into(),
        }];
        let _ = app.complete(Job::Status, unlocked_status(status));
        app
    };
    let mut app = waiting();
    assert_eq!(app.ui.passkey_requests.len(), 1);
    assert!(app.ui.passkey_pin);
    let _ = app.update(Message::PasskeyDecision("1a2b3c4d5e6f".into(), true));
    assert!(!app.busy(), "confirming needs the master password or PIN");
    let _ = app.update(Message::PasskeySecret("135790".to_string().into()));
    let _ = app.update(Message::PasskeyDecision("1a2b3c4d5e6f".into(), true));
    assert!(app.busy());
    assert!(
        app.vault.passkey_secret.expose().is_empty(),
        "the secret is not kept"
    );
    let mut app = waiting();
    let _ = app.update(Message::PasskeyDecision("1a2b3c4d5e6f".into(), false));
    assert!(app.busy(), "refusing needs nothing typed");
    // The request disappears from the next status, and the field is cleared.
    let mut app = waiting();
    let _ = app.update(Message::PasskeySecret("half-typed".to_string().into()));
    let _ = app.complete(Job::Status, unlocked_status(ServerStatus::new(false, None)));
    assert!(app.ui.passkey_requests.is_empty());
    assert!(app.vault.passkey_secret.expose().is_empty());

    // PINs must match before they are sent.
    let mut app = waiting();
    let _ = app.update(Message::PinNew("135790".to_string().into()));
    let _ = app.update(Message::PinConfirm("135791".to_string().into()));
    let _ = app.update(Message::SavePasskeyPin(true));
    assert!(!app.busy());
    let _ = app.update(Message::PinNew("135790".to_string().into()));
    let _ = app.update(Message::PinConfirm("135790".to_string().into()));
    let _ = app.update(Message::SavePasskeyPin(true));
    assert!(app.busy());
    assert!(app.vault.pin_new.expose().is_empty() && app.vault.pin_confirm.expose().is_empty());
}

#[test]
fn bulk_changes_applied_as_deltas_finish_without_reloading_the_list() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.vault.query.clear();
    app.replace_items(vec![summary(1), summary(2)]);
    app.vault_revision = Some(10);
    app.vault.items_revision = Some(10);
    let _ = app.update(Message::ToggleSelecting);
    let _ = app.update(Message::SelectAllShown);
    let _ = app.update(Message::BulkStart(BulkOp::Favorite(true)));
    assert!(app.busy());
    for (step, id) in [1, 2].into_iter().enumerate() {
        let mut changed = summary(id);
        changed.favorite = true;
        changed.revision = 2;
        let mut response = RpcResponse::success(ResponsePayload::Message("Updated.".into()));
        response.session_id = app.connection.session.clone();
        response.changes = Some(pm_service::vault::ItemChanges {
            base_revision: 10 + step as u64,
            revision: 11 + step as u64,
            items: vec![changed],
            removed: vec![],
        });
        // `finish` marks the request idle before completing it.
        app.request_state = RequestState::Idle;
        let _ = app.complete(Job::Bulk, server_reply(response));
    }
    assert!(
        app.vault.selection.is_none(),
        "a finished run leaves selection mode"
    );
    assert!(app.notice.contains("Added 2 items"), "{}", app.notice);
    assert!(
        !app.busy(),
        "deltas updated the list, so no full reload was sent"
    );
    assert!(app.vault.items.iter().all(|item| item.favorite));
    assert_eq!(app.vault.items_revision, Some(12));
}

#[test]
fn bulk_trash_confirms_then_changes_each_selected_item_in_turn() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.vault.query.clear();
    app.replace_items(vec![summary(1), summary(2), summary(3)]);
    let _ = app.update(Message::ToggleSelecting);
    let _ = app.update(Message::SelectItem(1));
    let _ = app.update(Message::SelectItem(3));
    let _ = app.update(Message::SelectItem(1));
    let _ = app.update(Message::SelectItem(1));
    assert_eq!(selected_ids(&app), vec![1, 3]);

    // Trash asks first; nothing is sent until confirmed.
    let _ = app.update(Message::BulkStart(BulkOp::Trash));
    assert!(app.vault.selection.as_ref().unwrap().confirming_trash());
    assert!(!app.busy());
    let _ = app.update(Message::BulkConfirm);
    assert!(app.busy());
    assert_eq!(running_bulk(&app).queue.len(), 1, "one sent, one waiting");

    let session = "a".repeat(64);
    let done = || {
        reply(
            ResponsePayload::Message("Item moved to trash.".into()),
            Some(&session),
        )
    };
    let _ = app.complete(Job::Bulk, done());
    assert_eq!(running_bulk(&app).queue.len(), 0);
    let _ = app.complete(Job::Bulk, done());
    assert!(app.notice.contains("Moved 2 items"), "{}", app.notice);
    assert!(app.vault.selection.is_none());

    // Tagging needs a tag. (The finished batch reloaded the list; let that settle.)
    app.request_state = RequestState::Idle;
    let _ = app.update(Message::ToggleSelecting);
    let _ = app.update(Message::SelectAllShown);
    assert_eq!(selected_ids(&app).len(), 3);
    let _ = app.update(Message::BulkStart(BulkOp::Tag(String::new())));
    assert!(app.vault.selection.as_ref().unwrap().bulk().is_none());
    let _ = app.update(Message::BulkTag("work".into()));
    let _ = app.update(Message::BulkStart(BulkOp::Tag(String::new())));
    assert_eq!(running_bulk(&app).op, BulkOp::Tag("work".into()));
}

fn selected_ids(app: &App) -> Vec<usize> {
    app.vault
        .selection
        .as_ref()
        .map(|selection| selection.ids.iter().copied().collect())
        .unwrap_or_default()
}

fn running_bulk(app: &App) -> &Bulk {
    app.vault
        .selection
        .as_ref()
        .and_then(Selection::bulk)
        .expect("a bulk change is running")
}

#[test]
fn a_refused_bulk_step_ends_the_run_and_says_how_far_it_got() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.vault.query.clear();
    app.replace_items(vec![summary(1), summary(2), summary(3)]);
    let _ = app.update(Message::ToggleSelecting);
    let _ = app.update(Message::SelectAllShown);
    let _ = app.update(Message::BulkStart(BulkOp::Favorite(true)));
    let session = "a".repeat(64);
    let _ = app.complete(
        Job::Bulk,
        reply(ResponsePayload::Message("Updated.".into()), Some(&session)),
    );
    assert_eq!(running_bulk(&app).queue.len(), 1);

    // The second step is refused by the server (not lost in transport).
    app.request_state = RequestState::Idle;
    let mut refused = RpcResponse::message(ResponseCode::Failure, "Item is read-only.");
    refused.session_id = Some(session.clone());
    let _ = app.complete(Job::Bulk, server_reply(refused));
    assert!(
        app.notice
            .contains("Stopped after 1 of 3 items: Item is read-only."),
        "{}",
        app.notice
    );
    let selection = app
        .vault
        .selection
        .as_ref()
        .expect("the chosen items are kept");
    assert!(selection.bulk().is_none(), "no run is left behind");
    assert_eq!(selection.ids.len(), 3);
    assert!(
        matches!(app.request_state, RequestState::Busy { job: Job::List, .. }),
        "the list reloads to show what changed"
    );

    // A later step reply (from a superseded request) cannot restart it.
    let _ = app.complete(
        Job::Bulk,
        reply(ResponsePayload::Message("Updated.".into()), Some(&session)),
    );
    assert!(app.vault.selection.as_ref().unwrap().bulk().is_none());
}

#[test]
fn search_preserves_unicode_boundaries_and_refreshes_normalized_text() {
    let mut app = unlocked();
    app.replace_items(vec![ItemSummary {
        name: "ÉCOLE".into(),
        username: Some("ÜSER".into()),
        ..summary(1)
    }]);
    for (query, expected) in [
        ("  ÉCOLE  ", vec![0]),
        ("ÜS", vec![0]),
        ("écoleüser", vec![]),
        ("\0", vec![]),
        ("", vec![0]),
    ] {
        app.vault.query = query.into();
        assert_eq!(*app.matching_items(), expected, "query {query:?}");
        assert_eq!(*app.matching_items(), expected, "cached query {query:?}");
    }
    app.vault.query = "école".into();
    assert_eq!(*app.matching_items(), vec![0]);
    app.replace_items(vec![ItemSummary {
        name: "Changed".into(),
        revision: 2,
        ..summary(1)
    }]);
    assert!(app.matching_items().is_empty());
    app.vault.query = "changed".into();
    assert_eq!(*app.matching_items(), vec![0]);
}

#[test]
fn tools_new_vault_is_named_and_opened_like_onboarding() {
    use workflows::{Action, Event, VaultOperation};
    let mut app = app();
    app.connection.running = true;
    let credentials = &mut app.workspace.credentials;
    credentials.vault_operation = VaultOperation::Create;
    credentials.password = "cobalt-raindrop-otter-galaxy-742".into();
    credentials.confirmation = credentials.password.clone();
    assert_eq!(
        app.workspace
            .prepare(Action::NewVault, &app)
            .err()
            .as_deref(),
        Some("Choose a vault name with 1–80 characters and no line breaks.")
    );
    app.workspace.credentials.vault_name = " Travel ".into();
    let _ = app.update(Message::Workflow(Event::Run(Action::NewVault)));
    assert!(app.workspace.prepared.is_some(), "creating asks first");
    let _ = app.update(Message::Workflow(Event::Confirm));
    assert!(app.workspace.credentials.password.is_empty());
    assert_eq!(app.connection.creation.as_ref().unwrap().name, "Travel");
    app.finish_task(
        app.serial,
        Job::Workflow(Action::NewVault),
        Ok(reply(
            ResponsePayload::Vault(pm_service::protocol::VaultReference {
                vault_file: "travel.enc".into(),
            }),
            None,
        )),
    );
    // The vault the server named is saved under its name and unlocked.
    assert_eq!(app.connection.vault.as_deref(), Some("travel.enc"));
    assert!(app.connection.creation.is_none());
    assert!(app.workspace.credentials.vault_name.is_empty());
    assert_eq!(app.notice, "Opening your new vault…");
    assert!(app.busy());
}

#[test]
fn a_failed_tools_vault_creation_forgets_its_credentials() {
    use workflows::Action;
    let mut app = app();
    app.connection.running = true;
    app.connection.creation = Some(Creation {
        key: pm_service::types::PasswordType::Password("synthetic".into()),
        name: "Travel".into(),
    });
    let mut response = RpcResponse::success(ResponsePayload::Message(String::new()));
    response.code = ResponseCode::Failure as i32;
    app.finish_task(
        app.serial,
        Job::Workflow(Action::NewVault),
        Ok(server_reply(response)),
    );
    assert!(app.connection.creation.is_none());
}

#[test]
fn opening_an_item_from_another_launch_waits_for_the_request_in_flight() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.vault.items = vec![summary(1), summary(7)];
    app.vault.items_revision = Some(1);
    let _ = app.update(Message::ToggleFavorite);
    let serial = app.serial;
    let _ = app.update(Message::Raise(instance::Request::Open(7)));
    assert_eq!(app.serial, serial, "the favorite reply must not be dropped");
    assert_eq!(app.ui.open_after_unlock, Some(7));
    // Other user jobs cannot replace the request either; lifecycle work can.
    let _ = app.load_items();
    assert_eq!(app.serial, serial);
    // Once it finishes, the requested item opens.
    app.finish_task(
        serial,
        Job::Favorite(1),
        Err(Failure::from("synthetic".to_owned())),
    );
    assert!(app.ui.open_after_unlock.is_none());
    assert!(
        app.busy() && app.serial > serial,
        "the item request is sent"
    );
    let serial = app.serial;
    let _ = app.update(Message::Lock);
    assert!(app.serial > serial, "locking always replaces the request");
}

#[test]
fn request_states_carry_their_progress_and_watches_start_passive() {
    let mut app = unlocked();
    app.ui.notice_error = true;
    let _ = app.launch(Job::Workflow(workflows::Action::WatchOtp), || {
        Ok(Reply::Copied)
    });
    assert!(app.polling(), "a watch is a passive read from the start");
    assert!(
        app.ui.notice_error,
        "a passive read keeps the error on screen"
    );
    let _ = app.launch(Job::Save, || Ok(Reply::Copied));
    assert!(matches!(
        &app.request_state,
        RequestState::Busy { job: Job::Save, label, .. } if label == "Saving item…"
    ));
    assert!(!app.ui.notice_error);
    app.request_state = RequestState::Idle;
    let serial = app.serial;
    let _ = app.launch(Job::OpenWebsite, || Ok(Reply::WebsiteOpened));
    assert_eq!(app.request_state, RequestState::Idle);
    assert!(app.serial > serial);
}

#[test]
fn session_scoped_jobs_name_their_session() {
    let app = unlocked();
    let session = app.connection.session.clone();
    for job in [
        Job::Save,
        Job::Item,
        Job::Workflow(workflows::Action::Rekey),
    ] {
        assert!(job.session_scoped(), "{job:?}");
        assert_eq!(
            app.envelope(job, ServerCommand::Status, None)
                .expected_session,
            session
        );
    }
    for job in [
        Job::Status,
        Job::Unlock,
        Job::Lock { close: None },
        Job::Stop { restart: false },
    ] {
        assert!(!job.session_scoped() && job.changes_session(), "{job:?}");
        assert!(
            app.envelope(job, ServerCommand::Status, None)
                .expected_session
                .is_none()
        );
    }
    assert!(Job::Workflow(workflows::Action::Rekey).changes_session());
    assert!(!Job::Workflow(workflows::Action::Audit).changes_session());
}

#[test]
fn discarding_changes_on_close_still_follows_the_lock_policy() {
    use pm_service::config::CloseAction;
    let id = iced::window::Id::unique();
    for (policy, expected) in [
        (CloseAction::Lock, presentation::CloseFlow::Locking(id)),
        (CloseAction::Ask, presentation::CloseFlow::ChooseLock(id)),
    ] {
        let mut app = unlocked();
        app.request_state = RequestState::Idle;
        app.conf.desktop.close_action = policy;
        app.vault.editor.as_mut().unwrap().dirty = true;
        let _ = app.update(Message::CloseRequested(id));
        assert_eq!(app.ui.close, presentation::CloseFlow::ConfirmDiscard(id));
        let _ = app.update(Message::ConfirmClose);
        assert_eq!(app.ui.close, expected, "{policy:?}");
        assert_eq!(app.busy(), policy == CloseAction::Lock);
    }
}

#[test]
fn a_failed_lock_to_close_never_closes_on_a_later_lock() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    app.conf.desktop.close_action = pm_service::config::CloseAction::Lock;
    let id = iced::window::Id::unique();
    let _ = app.update(Message::CloseRequested(id));
    assert_eq!(app.ui.close, presentation::CloseFlow::Locking(id));
    // A second close request while locking changes nothing.
    let _ = app.update(Message::CloseRequested(id));
    assert_eq!(app.ui.close, presentation::CloseFlow::Locking(id));
    let mut refused = RpcResponse::message(ResponseCode::Failure, "refused");
    refused.session_id = app.connection.session.clone();
    app.finish_task(
        app.serial,
        Job::Lock { close: Some(id) },
        Ok(server_reply(refused)),
    );
    assert_eq!(app.ui.close, presentation::CloseFlow::Open);
    // A later lock only locks: its completion refreshes status instead of closing.
    app.request_state = RequestState::Idle;
    let _ = app.update(Message::Lock);
    app.finish_task(
        app.serial,
        Job::Lock { close: None },
        Ok(reply(ResponsePayload::Message("Locked".into()), None)),
    );
    assert!(app.polling());
    assert_eq!(app.ui.close, presentation::CloseFlow::Open);
}

#[test]
fn follow_ups_travel_with_their_job() {
    let mut app = super::tests::app();
    app.connection.running = true;
    let _ = app.complete(
        Job::Stop { restart: true },
        reply(ResponsePayload::Message("Stopped".into()), None),
    );
    assert_eq!(app.notice, "Restarting the local service…");
    assert!(app.busy(), "the restart connects again");
    let mut app = super::tests::app();
    app.connection.running = true;
    let _ = app.complete(
        Job::Stop { restart: false },
        reply(ResponsePayload::Message("Stopped".into()), None),
    );
    assert_eq!(app.notice, "Server stopped.");
    assert!(!app.busy());
    for then_connect in [false, true] {
        let mut app = super::tests::app();
        app.finish_task(
            app.serial,
            Job::DiscoverVaults { then_connect },
            Err(Failure::from("unreadable".to_owned())),
        );
        assert_eq!(app.busy(), then_connect);
    }
}

#[test]
fn tagged_notices_become_plain_when_their_text_changes() {
    let mut notice = Notice::tagged(NoticeKind::GeneratedReady, "New secret ready.");
    assert_eq!(notice.kind(), NoticeKind::GeneratedReady);
    assert!(notice.starts_with("New secret ready."));
    notice.push_str(" More.");
    assert_eq!(notice.kind(), NoticeKind::Plain);
    let mut app = app();
    let conf = app.conf.clone();
    app.apply_configuration(conf);
    assert_eq!(app.notice.kind(), NoticeKind::SettingsReloaded);
    // The same words written by other code are not the reload notice.
    app.notice = "Settings reloaded.".into();
    assert_eq!(app.notice.kind(), NoticeKind::Plain);
}

#[test]
fn locking_clears_session_inputs_and_filters() {
    let mut app = unlocked();
    app.vault.pin_new = "1234".into();
    app.vault.pin_confirm = "1234".into();
    app.vault.passkey_secret = "master".into();
    app.ui.passkey_requests = vec![];
    app.vault.tag = Some("work".into());
    app.ui.master_error = Some("too weak");
    app.vault.remove_attachment = Some(AttachmentRemoval {
        id: 1,
        revision: 3,
        name: "codes.pdf".into(),
    });
    // The rest of the per-session view.
    app.replace_items(vec![
        ItemSummary {
            tags: vec!["work".into()],
            ..summary(1)
        },
        summary(2),
    ]);
    app.vault.items_revision = Some(4);
    app.vault.query = "bank".into();
    app.vault.kind = Some(ItemKind::Login);
    let _ = app.update(Message::FilterFavorites(true));
    app.vault.item_page = 1;
    app.vault.item = Some(item());
    app.vault.delete_confirm = true;
    app.vault.reveal_until = Some(Instant::now() + Duration::from_secs(15));
    app.vault.selection = Some(Selection::default());
    app.vault.undo_trash = Some((1, "a".repeat(64)));
    app.vault.active_vault = Some(("vault.enc".into(), "a".repeat(64)));
    drop(app.matching_items());
    assert_eq!(app.available_tags().len(), 1, "fills the list caches");
    let _ = app.update(Message::Lock);
    assert!(app.vault.pin_new.is_empty() && app.vault.pin_confirm.is_empty());
    assert!(app.vault.passkey_secret.is_empty());
    assert!(app.vault.tag.is_none());
    assert!(app.ui.master_error.is_none());
    assert!(app.vault.remove_attachment.is_none());
    assert!(app.vault.items.is_empty() && app.vault.items_revision.is_none());
    assert!(app.vault.query.is_empty() && app.vault.kind.is_none());
    assert!(
        !app.vault.favorites_only,
        "the next session's list opens unfiltered"
    );
    assert_eq!(app.vault.item_page, 0);
    assert!(app.vault.item.is_none() && app.vault.editor.is_none());
    assert!(!app.vault.delete_confirm && app.vault.reveal_until.is_none());
    assert!(app.vault.selection.is_none() && app.vault.undo_trash.is_none());
    assert!(app.vault.active_vault.is_none());
    assert!(app.available_tags().is_empty());
}

#[test]
fn closing_an_item_closes_its_editor_and_confirmations() {
    let mut app = unlocked();
    app.vault.item = Some(item());
    app.vault.delete_confirm = true;
    app.vault.remove_attachment = Some(AttachmentRemoval {
        id: 1,
        revision: 3,
        name: "codes.pdf".into(),
    });
    let _ = app.update(Message::Navigate(Navigate::Close));
    assert!(app.vault.item.is_none() && app.vault.editor.is_none());
    assert!(!app.vault.delete_confirm && app.vault.remove_attachment.is_none());
}

#[test]
fn attachment_removal_is_bound_to_the_item_it_was_asked_on() {
    let mut app = unlocked();
    app.vault.editor = Editor::Closed;
    let attachment = pm_service::vault::AttachmentInfo {
        name: "codes.pdf".into(),
        size: 2048,
        added: String::new(),
    };
    let mut first = item();
    first.attachments = vec![attachment.clone()];
    app.vault.item = Some(first);
    let _ = app.update(Message::RemoveAttachment(0));
    // Another item with an attachment of the same name is now open.
    let mut other = item();
    other.id = 2;
    other.attachments = vec![attachment];
    app.vault.item = Some(other);
    let _ = app.update(Message::ConfirmRemoveAttachment);
    assert!(
        !app.busy(),
        "the confirmation never removes another item's file"
    );
}

fn list_page(
    ids: impl Iterator<Item = usize>,
    total: usize,
    cursor: Option<&str>,
    revision: u64,
) -> Reply {
    reply(
        ResponsePayload::ItemPage(pm_service::vault::ItemPage {
            truncated: false,
            cursor: cursor.map(str::to_owned),
            revision,
            facets: Some(pm_contracts::vault::ListFacets {
                total,
                tags: vec!["Zeta".into(), "alpha".into(), "ALPHA".into()],
                duo_accounts: vec![],
            }),
            items: ids.map(summary).collect(),
            total,
        }),
        Some(&"a".repeat(64)),
    )
}

/// An idle, unlocked app showing the first 200 of `total` items at revision 7.
fn first_page(total: usize) -> (App, u64) {
    let mut app = app();
    app.connection.running = true;
    app.connection.session = Some("a".repeat(64));
    let _ = app.complete(Job::List, list_page(1..=200, total, Some("cursor"), 7));
    let generation = app.vault.loading.as_ref().unwrap().generation;
    (app, generation)
}

fn list_rest(app: &mut App, generation: u64, result: Result<Reply, Failure>) {
    let message = Message::ListRest(
        app.connection.endpoint,
        "a".repeat(64),
        generation,
        Arc::new(result),
    );
    let _ = app.update(message);
}

#[test]
fn the_list_shows_its_first_page_then_the_whole_list_without_blocking() {
    let (mut app, generation) = first_page(450);
    assert!(!app.busy());
    assert_eq!(app.vault.items.len(), 200);
    // The first page's facets name every tag, deduplicated and sorted as usual.
    assert_eq!(*app.available_tags(), ["alpha", "Zeta"]);
    // A reply for an older load is ignored.
    list_rest(
        &mut app,
        generation + 1000,
        Ok(list_page(1..=450, 450, None, 7)),
    );
    assert_eq!(app.vault.items.len(), 200);
    list_rest(&mut app, generation, Ok(list_page(1..=452, 452, None, 8)));
    let ids: Vec<_> = app.vault.items.iter().map(|item| item.id).collect();
    assert_eq!(ids, (1..=452).collect::<Vec<_>>());
    assert!(app.vault.loading.is_none());
    assert_eq!(app.vault.items_revision, Some(8));
    // Once loaded, tags come from the items again (these have none).
    assert!(app.available_tags().is_empty());
}

#[test]
fn a_list_that_cannot_finish_loading_says_so() {
    let (mut app, generation) = first_page(300);
    list_rest(
        &mut app,
        generation,
        Err(Failure::from("refused".to_owned())),
    );
    assert!(app.vault.loading.is_none());
    assert_eq!(app.vault.items.len(), 200);
    assert!(app.notice.contains("Some items could not be loaded"));
}

#[test]
fn a_new_list_replaces_one_still_loading() {
    let (mut app, generation) = first_page(450);
    let _ = app.complete(
        Job::RefreshItem(1, ItemIntent::View),
        list_page(1..=10, 10, None, 9),
    );
    assert!(app.vault.loading.is_none());
    list_rest(&mut app, generation, Ok(list_page(1..=450, 450, None, 7)));
    assert_eq!(app.vault.items.len(), 10);
}

#[test]
fn narrowing_a_search_matches_the_same_items_as_a_fresh_search() {
    let mut app = app();
    app.replace_items(
        (1..=300)
            .map(|id| ItemSummary {
                name: format!("Account {id}"),
                username: Some(format!("user{}", id % 7)),
                tags: vec![format!("T{}", id % 3)],
                favorite: id % 5 == 0,
                ..summary(id)
            })
            .collect(),
    );
    for (query, tag, favorites) in [
        ("", None, false),
        ("a", None, false),
        ("ac", None, false),
        ("account 1", None, false),
        ("account 12", None, false),
        ("account 1", None, false),
        ("account 1", Some("t1"), false),
        ("account 11", Some("t1"), false),
        ("account 11", Some("t1"), true),
        ("user", None, false),
        ("user3", None, false),
        ("  USER3 ", None, false),
        ("t2", None, false),
    ] {
        app.vault.query = query.into();
        app.vault.tag = tag.map(str::to_owned);
        app.vault.favorites_only = favorites;
        let refined = app.matching_items().clone();
        let items = std::mem::take(&mut app.vault.items);
        app.replace_items(items);
        assert_eq!(
            *app.matching_items(),
            refined,
            "{query:?} {tag:?} {favorites}"
        );
    }
}

#[test]
fn only_rows_near_the_visible_part_of_the_list_are_built() {
    let mut app = app();
    app.ui.height = 800.0;
    app.vault.viewport_height = 10.0 * view::ROW_PITCH;
    app.vault.scroll_y = 50.0 * view::ROW_PITCH;
    let rows = view::row_window(&app, 200);
    assert!(
        rows.start <= 50 && rows.end >= 60 && rows.len() < 30,
        "{rows:?}"
    );
    // A shrunken page clamps the offset before the list reports it.
    app.vault.scroll_y = 1e6;
    let rows = view::row_window(&app, 200);
    assert!(rows.end == 200 && rows.start <= 190, "{rows:?}");
    assert_eq!(view::row_window(&app, 5), 0..5);
    // Scrolling row by row keeps the visible rows and some overscan built,
    // while the window (the lazy list's key) changes only every few rows.
    let mut windows = std::collections::BTreeSet::new();
    for first in 0..190 {
        app.vault.scroll_y = first as f32 * view::ROW_PITCH + 1.0;
        let rows = view::row_window(&app, 200);
        assert!(
            rows.start + 2 <= first.max(2) && rows.end >= (first + 13).min(200),
            "{first}: {rows:?}"
        );
        windows.insert((rows.start, rows.end));
    }
    assert!(windows.len() <= 190 / 5, "{} windows", windows.len());
}

#[test]
fn tab_between_rows_scrolls_only_when_the_next_row_is_hidden() {
    let mut app = app();
    app.replace_items((1..=300).map(summary).collect());
    app.vault.viewport_height = 10.0 * view::ROW_PITCH;
    let rows = app.page_rows();
    assert_eq!(rows.len(), presentation::ITEM_PAGE_SIZE);
    let _ = app.move_list_focus(rows[3], false);
    assert_eq!(app.vault.scroll_y, 0.0);
    let _ = app.move_list_focus(rows[9], false);
    assert_eq!(
        app.vault.scroll_y,
        view::ROW_HEIGHT,
        "row 10 scrolls just into view"
    );
    let _ = app.move_list_focus(rows[1], true);
    assert_eq!(app.vault.scroll_y, 0.0);
}

/// Deliver the reply to the order the list last asked for.
fn list_order(app: &mut App, result: Result<Reply, Failure>) {
    let message = Message::ListOrder(
        app.connection.endpoint,
        "a".repeat(64),
        app.vault.order_requested.expect("an order was requested"),
        Arc::new(result),
    );
    let _ = app.update(message);
}

#[test]
fn the_list_follows_the_service_order_and_asks_again_when_it_changes() {
    use presentation::ItemSort;
    let mut app = unlocked();
    app.vault.query.clear();
    app.vault.item = None;
    app.vault.editor = Editor::Closed;
    app.replace_items(vec![summary(1), summary(2), summary(3)]);
    let _ = app.update(Message::SortItems(ItemSort::NameReversed));
    assert!(app.vault.order_requested.is_none(), "names need no request");
    assert_eq!(app.page_rows(), [3, 2, 1]);

    let _ = app.update(Message::SortItems(ItemSort::Changed));
    assert!(!app.busy(), "sorting never blocks the window");
    list_order(&mut app, Ok(list_page([2, 3, 1].into_iter(), 3, None, 7)));
    assert_eq!(app.page_rows(), [2, 3, 1]);
    assert_eq!(app.adjacent_item(true), Some(2));

    // Searching keeps the order; clearing the search restores every item.
    let _ = app.update(Message::Search("no such item".into()));
    assert!(app.page_rows().is_empty());
    let _ = app.update(Message::Search(String::new()));
    assert_eq!(app.page_rows(), [2, 3, 1]);

    // A changed list is ordered again; until then a new item comes first.
    let first = app.vault.order_requested.unwrap();
    app.replace_items(vec![summary(1), summary(2), summary(3), summary(4)]);
    let _ = app.update(Message::HideSecrets);
    assert_ne!(app.vault.order_requested, Some(first));
    assert_eq!(app.page_rows(), [4, 2, 3, 1]);
    // The reply for the older list is ignored.
    let _ = app.update(Message::ListOrder(
        app.connection.endpoint,
        "a".repeat(64),
        first,
        Arc::new(Ok(list_page([1, 2, 3].into_iter(), 3, None, 7))),
    ));
    assert_eq!(app.page_rows(), [4, 2, 3, 1]);

    // A refused order is reported once, not requested in a loop.
    let asked = app.vault.order_requested;
    list_order(&mut app, Err(Failure::from("refused".to_owned())));
    assert!(app.notice.contains("could not be sorted"));
    assert_eq!(app.vault.order_requested, asked);

    // The name order needs nothing from the service.
    let _ = app.update(Message::SortItems(ItemSort::Name));
    assert_eq!(app.page_rows(), [1, 2, 3, 4]);

    // Leaving an order before its reply arrives does not keep it from loading
    // when it is chosen again.
    let _ = app.update(Message::SortItems(ItemSort::Changed));
    let left = app
        .vault
        .order_requested
        .expect("asked again after a refusal");
    let _ = app.update(Message::SortItems(ItemSort::Name));
    let _ = app.update(Message::ListOrder(
        app.connection.endpoint,
        "a".repeat(64),
        left,
        Arc::new(Ok(list_page([3, 1, 4, 2].into_iter(), 4, None, 7))),
    ));
    assert_eq!(app.page_rows(), [1, 2, 3, 4]);
    let _ = app.update(Message::SortItems(ItemSort::Changed));
    list_order(
        &mut app,
        Ok(list_page([3, 1, 4, 2].into_iter(), 4, None, 7)),
    );
    assert_eq!(app.page_rows(), [3, 1, 4, 2]);
}
