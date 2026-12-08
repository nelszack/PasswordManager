use super::*;
use crate::gui::tests::server_reply;
use password_manager::protocol::{AuthenticatorResponse, RpcResponse};

fn app() -> App {
    let mut app = super::super::tests::app();
    app.connection.running = true;
    app.connection.session = Some("a".repeat(64));
    app.vault.items.push(ItemSummary {
        tags: vec![],
        favorite: false,
        id: 7,
        revision: 11,
        name: "Work".into(),
        username: Some("alice".into()),
        kind: ItemKind::Login,
        urls: vec![],
        has_totp: true,
        has_duo: true,
    });
    app.workspace.selected = Some(Choice {
        id: 7,
        label: "7 · Work".into(),
    });
    app
}

fn duo_request() -> DuoPushRequest {
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    DuoPushRequest {
        id: "request-1".into(),
        application: "Work VPN".into(),
        username: "alice".into(),
        location: "Example City".into(),
        summary: "New login".into(),
        expires_at,
        code_digits: Some(3),
        unsupported: None,
        fingerprint: "reviewed-fingerprint".into(),
    }
}

fn receive_duo(app: &mut App, requests: Vec<DuoPushRequest>) {
    let context = InFlight {
        serial: app.serial,
        action: Action::Requests,
        target: Some(WatchTarget::selected(app).unwrap()),
        secret_epoch: app.workspace.secret_epoch,
    };
    app.workspace
        .receive(ResponsePayload::DuoRequests(requests), Some(&context));
}

/// The reply to the request in flight or, with none, to a request sent now
/// for the watched (or selected) item.
fn context(app: &mut App, action: Action) -> Option<InFlight> {
    let fresh = InFlight {
        serial: app.serial,
        action,
        target: app
            .workspace
            .watch
            .otp_target()
            .or(app.workspace.watch.duo_target())
            .cloned()
            .or_else(|| WatchTarget::selected(app).ok()),
        secret_epoch: app.workspace.secret_epoch,
    };
    Some(app.workspace.inflight.take().unwrap_or(fresh))
}

fn complete_otp(
    app: &mut App,
    action: Action,
    payload: ResponsePayload,
) -> Task<super::super::Message> {
    let context = context(app, action);
    app.complete_otp_watch(action, payload, context)
}

fn complete_duo(app: &mut App, payload: ResponsePayload) -> Task<super::super::Message> {
    let context = app.workspace.inflight.take();
    app.complete_duo_requests(payload, context)
}

fn workflow_reply(app: &App, payload: ResponsePayload) -> Reply {
    crate::gui::tests::reply(payload, app.connection.session.as_deref())
}

fn history_page() -> ResponsePayload {
    ResponsePayload::History(password_manager::vault::HistoryPage {
        history: vec!["yesterday".into()],
    })
}

fn load_history(app: &mut App) {
    let _ = app.workflow(Event::Run(Action::History));
    let reply = workflow_reply(app, history_page());
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::History),
        Arc::new(Ok(reply)),
    ));
}

fn add_other_account(app: &mut App) {
    let mut other = app.vault.items[0].clone();
    other.id = 8;
    other.name = "Other".into();
    other.has_duo = false;
    app.vault.items.push(other);
}

#[test]
fn queued_current_vault_actions_cannot_dispatch_without_an_unlock_session() {
    let mut app = app();
    app.connection.session = None;
    app.connection.vault = Some("selected.enc".into());
    app.workspace.files.path = absolute("synthetic-transfer.json").unwrap();
    app.workspace.credentials.password = "synthetic fixture password".into();
    app.workspace.credentials.confirmation = app.workspace.credentials.password.clone();
    app.workspace.credentials.vault_name = "Synthetic vault".into();
    for action in [
        Action::History,
        Action::Trash,
        Action::Purge(None),
        Action::Audit,
        Action::Backup,
        Action::Export,
        Action::Rekey,
        Action::Search,
        Action::Import,
        Action::PreviewImport,
    ] {
        let Err(error) = app.workspace.prepare(action, &app) else {
            panic!("{action:?} must require a reviewed unlock session");
        };
        assert_eq!(error, "Unlock a vault first.");
    }
    for action in [Action::NewVault, Action::RestoreBackup, Action::DeleteVault] {
        assert!(app.workspace.prepare(action, &app).is_ok(), "{action:?}");
    }
    app.workspace.files.import_new = true;
    assert!(app.workspace.prepare(Action::PreviewImport, &app).is_ok());
    // Importing applies exactly what a preview showed, into a new vault too.
    assert_eq!(
        app.workspace.prepare(Action::Import, &app).err().as_deref(),
        Some("Preview the import first.")
    );
    app.workspace.files.review = Some("synthetic-review".into());
    assert!(app.workspace.prepare(Action::Import, &app).is_ok());
}

#[test]
fn item_actions_bind_to_the_reviewed_item_and_revision() {
    let mut app = app();
    app.workspace.authenticator.configuration = "JBSWY3DPEHPK3PXP".into();
    load_history(&mut app);
    for action in [
        Action::History,
        Action::RestorePassword(1),
        Action::SetOtp,
        Action::ShowOtp(false),
        Action::ShowOtp(true),
        Action::RemoveOtp,
        Action::Requests,
        Action::RemoveDuo,
    ] {
        let prepared = app.workspace.prepare(action, &app).unwrap();
        assert_eq!(prepared.revision, Some(11));
        assert_eq!(prepared.session, app.connection.session);
        assert!(matches!(
            prepared.command.revision_target(),
            Some(Target::Id(7))
        ));
    }
    app.vault.items.clear();
    assert!(app.workspace.prepare(Action::SetOtp, &app).is_err());
}

#[test]
fn history_does_not_follow_an_account_selected_on_the_vault_tab() {
    let mut app = app();
    app.tab = Tab::Tools;
    add_other_account(&mut app);
    load_history(&mut app);
    assert!(app.workspace.history_for(&app).is_some());

    let _ = app.update(super::super::Message::Tab(Tab::Vault));
    let _ = app.update(super::super::Message::Navigate(Navigate::Select(8)));
    let reply = workflow_reply(
        &app,
        ResponsePayload::Item(ItemDetail {
            attachments: vec![],
            tags: vec![],
            favorite: false,
            id: 8,
            revision: 11,
            name: "Other".into(),
            username: Some("alice".into()),
            kind: ItemKind::Login,
            urls: vec![],
            notes: None,
            password: None,
            has_secret: true,
            fields: vec![],
            has_totp: true,
            has_duo: false,
            otp_mode: None,
            is_passkey: false,
            created: String::new(),
            modified: String::new(),
        }),
    );
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Item,
        Arc::new(Ok(reply)),
    ));
    let _ = app.update(super::super::Message::Tab(Tab::Tools));

    assert_eq!(app.workspace.selected.as_ref().unwrap().id, 8);
    assert_eq!(
        app.workspace
            .history
            .result_target
            .as_ref()
            .unwrap()
            .choice
            .id,
        7
    );
    assert!(app.workspace.history_for(&app).is_none());
    assert!(
        app.workspace
            .prepare(Action::RestorePassword(1), &app)
            .is_err()
    );
}

#[test]
fn history_reply_keeps_its_initiating_account_instead_of_the_current_selection() {
    let mut app = app();
    add_other_account(&mut app);
    let _ = app.workflow(Event::Run(Action::History));
    app.workspace.selected = Some(Choice {
        id: 8,
        label: "Other".into(),
    });
    app.workspace.deliver(history_page());
    assert_eq!(
        app.workspace
            .history
            .result_target
            .as_ref()
            .unwrap()
            .choice
            .id,
        7
    );
    assert!(app.workspace.history_for(&app).is_none());
    assert!(
        app.workspace
            .prepare(Action::RestorePassword(1), &app)
            .is_err()
    );
    app.workspace.selected = Some(Choice {
        id: 7,
        label: "Work".into(),
    });
    assert!(app.workspace.history_for(&app).is_some());
}

#[test]
fn history_rejects_revision_session_and_availability_changes_before_or_after_reply() {
    for before_reply in [false, true] {
        for change in 0..4 {
            let mut app = app();
            let _ = app.workflow(Event::Run(Action::History));
            if !before_reply {
                app.workspace.deliver(history_page());
            }
            match change {
                0 => app.vault.items[0].revision += 1,
                1 => app.connection.session = Some("b".repeat(64)),
                2 => app.vault.items.clear(),
                _ => app.connection.running = false,
            }
            if before_reply {
                app.workspace.deliver(history_page());
            }
            assert!(app.workspace.history_for(&app).is_none());
            assert!(
                app.workspace
                    .prepare(Action::RestorePassword(1), &app)
                    .is_err()
            );
        }
    }
}

#[test]
fn history_confirmation_rechecks_the_reviewed_context_before_sending() {
    for change in 0..3 {
        let mut app = app();
        add_other_account(&mut app);
        load_history(&mut app);
        let prepared = app
            .workspace
            .prepare(Action::RestorePassword(1), &app)
            .unwrap();
        match change {
            0 => {
                app.workspace.selected = Some(Choice {
                    id: 8,
                    label: "Other".into(),
                })
            }
            1 => {
                app.vault.items[0].revision += 1;
                // Even a newly loaded page cannot validate an older confirmation.
                load_history(&mut app);
                assert!(app.workspace.history_for(&app).is_some());
            }
            _ => app.connection.session = Some("b".repeat(64)),
        }
        let serial = app.serial;
        let _ = app.execute_workflow(prepared);
        assert_eq!(
            app.serial, serial,
            "stale restoration must not send a request"
        );
        assert!(!app.busy());
    }
}

#[test]
fn failed_history_reload_cannot_relabel_an_older_page() {
    let mut app = app();
    add_other_account(&mut app);
    load_history(&mut app);
    app.workspace.selected = Some(Choice {
        id: 8,
        label: "Other".into(),
    });
    let _ = app.workflow(Event::Run(Action::History));
    assert!(app.workspace.result.is_none());
    assert!(app.workspace.history.result_target.is_none());
    assert_eq!(app.workspace.inflight_target().unwrap().choice.id, 8);

    let mut response = RpcResponse::message(ResponseCode::Failure, "synthetic history failure");
    response.session_id = app.connection.session.clone();
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::History),
        Arc::new(Ok(server_reply(response))),
    ));
    assert!(app.workspace.result.is_none());
    assert!(app.workspace.history_for(&app).is_none());
    assert!(
        app.workspace
            .prepare(Action::RestorePassword(1), &app)
            .is_err()
    );
}

#[test]
fn current_history_preserves_valid_password_restoration() {
    let mut app = app();
    load_history(&mut app);
    let prepared = app
        .workspace
        .prepare(Action::RestorePassword(1), &app)
        .unwrap();
    assert_eq!(prepared.revision, Some(11));
    assert_eq!(prepared.session, app.connection.session);
    assert!(prepared.confirmation.as_ref().unwrap().contains("Work"));
    assert!(
        prepared
            .confirmation
            .as_ref()
            .unwrap()
            .contains("yesterday")
    );
    assert!(matches!(
        &prepared.command,
        ServerCommand::RestorePassword {
            target: Target::Id(7),
            revision: 1
        }
    ));
    assert!(
        app.workspace
            .prepare(Action::RestorePassword(0), &app)
            .is_err()
    );
    assert!(
        app.workspace
            .prepare(Action::RestorePassword(2), &app)
            .is_err()
    );
    let serial = app.serial;
    let _ = app.execute_workflow(prepared);
    assert!(app.serial > serial);
    assert!(app.busy());
}

#[test]
fn history_without_a_request_context_is_ignored_and_clearing_the_vault_drops_context() {
    let mut app = app();
    app.workspace.receive(history_page(), None);
    assert!(app.workspace.result.is_none());
    load_history(&mut app);
    assert!(app.workspace.history.result_target.is_some());
    app.workspace.clear_vault();
    assert!(app.workspace.history.result_target.is_none());
    assert!(app.workspace.inflight.is_none());
    assert!(app.workspace.result.is_none());
}

#[test]
fn confirmation_holds_the_reviewed_command_and_cannot_cross_sessions() {
    let mut app = app();
    app.workspace.authenticator.configuration = "original-secret".into();
    let prepared = app.workspace.prepare(Action::SetOtp, &app).unwrap();
    assert!(prepared.confirmation.as_ref().unwrap().contains("Work"));
    assert!(
        !prepared
            .confirmation
            .as_ref()
            .unwrap()
            .contains("original-secret")
    );
    app.connection.session = Some("b".repeat(64));
    let _ = app.execute_workflow(prepared);
    assert!(!app.busy());
    assert!(app.notice.contains("session changed"));
}

#[test]
fn editing_inputs_cancels_the_pending_confirmation() {
    let mut app = app();
    app.workspace.authenticator.configuration = "first".into();
    app.workspace.prepared = Some(app.workspace.prepare(Action::SetOtp, &app).unwrap());
    let _ = app.workflow(Event::Field(Field::Configuration, "second".into()));
    assert!(app.workspace.prepared.is_none());
    assert!(!app.busy());
}

#[test]
fn file_operations_preserve_preview_and_conflict_policy_and_require_password_confirmation() {
    let mut app = app();
    let root = tempfile::tempdir().unwrap();
    app.workspace.files.path = root.path().join("items.json").to_str().unwrap().into();
    app.workspace.files.import_new = true;
    app.workspace.files.policy = Policy::KeepBoth;
    let preview = app.workspace.prepare(Action::PreviewImport, &app).unwrap();
    let ServerCommand::Import(request) = &preview.command else {
        panic!()
    };
    assert!(request.preview && request.new);
    assert_eq!(request.conflicts, ConflictPolicy::KeepBoth);
    assert!(request.key_pass.is_none());
    assert!(preview.confirmation.is_none());
    assert!(app.workspace.prepare(Action::Import, &app).is_err());
    app.workspace.credentials.password = "a sufficiently strong backup password".into();
    assert!(app.workspace.prepare(Action::Backup, &app).is_err());
    app.workspace.credentials.confirmation = app.workspace.credentials.password.clone();
    assert!(
        app.workspace
            .prepare(Action::Backup, &app)
            .unwrap()
            .confirmation
            .is_some()
    );
    assert!(
        app.workspace
            .prepare(Action::Export, &app)
            .unwrap()
            .confirmation
            .as_ref()
            .unwrap()
            .contains("plaintext")
    );
    assert!(app.workspace.prepare(Action::RestoreBackup, &app).is_err());
    app.connection.session = None;
    assert!(app.workspace.prepare(Action::RestoreBackup, &app).is_ok());
}

#[test]
fn uncertain_operations_block_new_mutations_but_allow_review_reads() {
    let mut app = app();
    app.recovery = Recovery::AwaitingOutcome("f".repeat(32));
    assert!(app.workspace.prepare(Action::ShowOtp(false), &app).is_err());
    assert!(app.workspace.prepare(Action::History, &app).is_ok());
    assert!(app.workspace.prepare(Action::Audit, &app).is_ok());
}

#[test]
fn purge_and_restore_require_a_reviewed_trash_entry() {
    let mut app = app();
    assert!(app.workspace.prepare(Action::Purge(None), &app).is_err());
    app.workspace.result = Some(ResponsePayload::Trash(password_manager::vault::TrashPage {
        trash: vec![password_manager::vault::TrashSummary {
            id: 9,
            name: "Deleted".into(),
            kind: ItemKind::Login,
            username: None,
            deleted: "today".into(),
            has_totp: false,
        }],
    }));
    let prepared = app.workspace.prepare(Action::Purge(Some(9)), &app).unwrap();
    assert!(prepared.confirmation.as_ref().unwrap().contains("Deleted"));
    assert!(
        app.workspace
            .prepare(Action::RestoreTrash(9), &app)
            .unwrap()
            .confirmation
            .is_none()
    );
    assert!(
        app.workspace
            .prepare(Action::RestoreTrash(10), &app)
            .is_err()
    );
}

#[test]
fn duo_decisions_capture_the_reviewed_fingerprint_and_verified_code() {
    let mut app = app();
    receive_duo(&mut app, vec![duo_request()]);
    assert!(
        app.workspace
            .prepare(Action::Respond(0, true), &app)
            .is_err()
    );
    app.workspace.authenticator.code = "123".into();
    let prepared = app
        .workspace
        .prepare(Action::Respond(0, true), &app)
        .unwrap();
    // The request card is the review, so a decision needs no second confirmation.
    assert!(prepared.confirmation.is_none());
    let ServerCommand::Duo(DuoCommand::Respond {
        request_id,
        fingerprint,
        code,
        approve,
        ..
    }) = &prepared.command
    else {
        panic!()
    };
    assert_eq!(request_id, "request-1");
    assert_eq!(fingerprint, "reviewed-fingerprint");
    assert_eq!(code.expose(), "123");
    assert!(approve);
    if let Some(DuoRequests { requests, .. }) = &mut app.workspace.duo.result {
        requests[0].expires_at = 0;
    }
    assert!(
        app.workspace
            .prepare(Action::Respond(0, true), &app)
            .is_err()
    );
}

#[test]
fn focus_loss_discards_late_secret_results_without_losing_mutation_receipts() {
    let mut app = app();
    let sent = InFlight {
        serial: app.serial,
        action: Action::ShowOtp(false),
        target: WatchTarget::selected(&app).ok(),
        secret_epoch: app.workspace.secret_epoch,
    };
    app.workspace.hide_secrets();
    app.workspace
        .receive(ResponsePayload::Secret("late secret".into()), Some(&sent));
    assert!(app.workspace.result.is_none());
    app.workspace.receive(
        ResponsePayload::Authenticator(AuthenticatorResponse {
            code: "123456".into(),
            expires_in: Some(30),
            counter: None,
            mode: "totp".into(),
        }),
        Some(&sent),
    );
    assert!(app.workspace.result.is_none());
    app.workspace.receive(
        ResponsePayload::Message("counter saved".into()),
        Some(&sent),
    );
    assert!(matches!(
        app.workspace.result,
        Some(ResponsePayload::Message(_))
    ));
}

#[test]
fn external_lock_clears_tools_credentials_results_and_confirmation() {
    let mut app = app();
    app.workspace.credentials.password = "password".into();
    app.workspace.authenticator.configuration = "otp seed".into();
    app.workspace.authenticator.code = "123".into();
    app.workspace.watch = workflows::ActiveWatch::duo(WatchTarget::selected(&app).unwrap());
    receive_duo(&mut app, vec![duo_request()]);
    app.workspace.prepared = Some(app.workspace.prepare(Action::SetOtp, &app).unwrap());
    let response = RpcResponse::success(ResponsePayload::Status(
        password_manager::protocol::ServerStatus::new(true, None),
    ));
    let _ = app.complete(Job::Status, server_reply(response));
    assert!(app.workspace.credentials.password.is_empty());
    assert!(app.workspace.authenticator.configuration.is_empty());
    assert!(app.workspace.authenticator.code.is_empty());
    assert!(app.workspace.watch.duo_target().is_none());
    assert!(app.workspace.duo.result.is_none());
    assert!(app.workspace.prepared.is_none());
    assert!(app.workspace.result.is_none());
}

#[test]
fn advanced_search_keeps_all_cli_filters_and_never_requests_secrets() {
    let mut app = app();
    app.workspace.search.notes = "note text".into();
    app.workspace.search.query = "search text".into();
    app.workspace.search.kind = Some(ItemKind::ApiSecret);
    app.workspace.search.has_otp = Some(false);
    app.workspace.search.weak = true;
    app.workspace.audit.stale_days = "30".into();
    app.workspace.search.sort = SortField::Modified;
    app.workspace.search.descending = true;
    app.workspace.search.tags = "work, , aws".into();
    app.workspace.search.favorites = true;
    let prepared = app.workspace.prepare(Action::Search, &app).unwrap();
    let ServerCommand::List(filter) = &prepared.command else {
        panic!()
    };
    assert_eq!(filter.notes.as_ref().unwrap().expose(), "note text");
    assert_eq!(filter.query.as_deref(), Some("search text"));
    assert_eq!(filter.list.kind, Some(ItemKind::ApiSecret));
    assert_eq!(filter.list.has_totp, Some(false));
    assert!(filter.list.weak && filter.list.descending);
    assert_eq!(filter.list.stale_days, Some(30));
    assert_eq!(filter.list.sort, SortField::Modified);
    assert_eq!(filter.list.tags, ["work", "aws"]);
    assert_eq!(filter.list.favorite, Some(true));
}

#[test]
fn passive_watch_does_not_extend_unlock_or_starve_status_checks() {
    let mut app = app();
    let prepared = app.workspace.prepare(Action::WatchOtp, &app).unwrap();
    assert!(!prepared.command.extends_unlock());
    assert!(!prepared.command.is_mutation());
    let now = Instant::now();
    app.tab = Tab::Tools;
    app.workspace.watch = workflows::ActiveWatch::otp(WatchTarget::selected(&app).unwrap());
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(1));
    app.connection.last_status = now - Duration::from_secs(2);
    let _ = app.update(super::super::Message::Tick(now));
    assert!(app.polling());
    assert!(!app.busy());
}

#[test]
fn subscribed_status_keeps_watches_running_between_safety_checks() {
    let mut app = app();
    let now = Instant::now();
    app.tab = Tab::Tools;
    app.workspace.watch = workflows::ActiveWatch::otp(WatchTarget::selected(&app).unwrap());
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(1));
    // Pushed status is current long after the last poll.
    app.connection.feed.subscribe();
    app.connection.last_status = now - Duration::from_secs(10);
    let _ = app.update(super::super::Message::Tick(now));
    assert!(
        app.polling(),
        "the watch polls without waiting for a status refresh"
    );
    assert!(!app.busy());
    // After a record was pushed during a user operation, status is requested
    // before any watch request.
    app.request_state = RequestState::Idle;
    app.connection.running = true;
    app.connection.feed.defer();
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(5));
    let last_status = app.connection.last_status;
    let _ = app.update(super::super::Message::Tick(now + Duration::from_secs(1)));
    assert!(app.polling());
    assert_ne!(
        app.connection.last_status, last_status,
        "the request is a status request, not a watch"
    );
    assert!(app.connection.feed.deferred(), "until its reply arrives");
}

#[test]
fn passive_watch_preserves_inputs_and_watch_target_when_selection_changes() {
    let mut app = app();
    app.workspace.authenticator.code = "123".into();
    app.workspace.credentials.password = "pending backup password".into();
    app.workspace.watch = workflows::ActiveWatch::duo(WatchTarget::selected(&app).unwrap());
    let prepared = app.workspace.prepare(Action::Requests, &app).unwrap();
    let _ = app.execute_workflow(prepared);
    assert!(app.polling());
    assert!(!app.busy());
    assert_eq!(app.workspace.authenticator.code.expose(), "123");
    assert_eq!(
        app.workspace.credentials.password.expose(),
        "pending backup password"
    );
    let serial = app.serial;
    let _ = app.workflow(Event::Select(Choice {
        id: 8,
        label: "Other".into(),
    }));
    assert!(app.serial > serial);
    assert!(!app.polling());
    assert!(app.workspace.watch.duo_target().is_some());
    assert_eq!(app.workspace.watch.duo_target().unwrap().choice.id, 7);
    assert!(app.workspace.duo_requests_for(&app).is_none());
}

#[test]
fn current_vault_import_keeps_its_report_selection_and_unlock_session() {
    let mut app = app();
    let report = password_manager::vault::ImportReport {
        total: 2,
        skipped: 2,
        ..Default::default()
    };
    let mut response = RpcResponse::success(ResponsePayload::ImportReport(report.clone()));
    response.session_id = app.connection.session.clone();
    let session = app.connection.session.clone();
    let _ = app.complete(Job::Workflow(Action::Import), server_reply(response));
    assert_eq!(app.connection.session, session);
    assert!(
        matches!(&app.workspace.result, Some(ResponsePayload::ImportReport(saved)) if saved == &report)
    );
    assert_eq!(app.workspace.selected.as_ref().unwrap().id, 7);
}

#[test]
fn confirmation_cannot_discard_edits_started_on_another_tab() {
    let mut app = app();
    app.workspace.authenticator.configuration = "synthetic seed".into();
    let prepared = app.workspace.prepare(Action::SetOtp, &app).unwrap();
    app.vault.editor = Editor::new(Draft {
        name: "Unsaved item".into(),
        dirty: true,
        ..Default::default()
    });
    let _ = app.execute_workflow(prepared);
    assert!(!app.busy());
    assert!(app.vault.editor.as_ref().unwrap().dirty);
    assert!(app.notice.contains("Save or discard"));
}

#[test]
fn opening_tools_does_not_enable_duo_watching_or_fetch_requests() {
    let mut app = app();
    let _ = app.update(super::super::Message::OpenItemTools(7));
    assert!(app.workspace.watch.duo_target().is_none());
    assert!(!app.polling() && !app.busy());
}

#[test]
fn duo_requests_and_secret_results_do_not_replace_each_other() {
    let mut app = app();
    app.workspace
        .deliver(ResponsePayload::Secret("temporary reveal".into()));
    let deadline = app.workspace.result_until;
    receive_duo(&mut app, vec![duo_request()]);
    assert_eq!(app.workspace.result_until, deadline);
    assert!(matches!(
        app.workspace.result,
        Some(ResponsePayload::Secret(_))
    ));
    app.workspace
        .deliver(ResponsePayload::Message("other operation finished".into()));
    assert_eq!(app.workspace.duo.result.as_ref().unwrap().requests.len(), 1);
    assert!(
        app.workspace
            .prepare(Action::Respond(0, false), &app)
            .is_ok()
    );
    app.workspace.hide_secrets();
    assert_eq!(app.workspace.duo.result.as_ref().unwrap().requests.len(), 1);
}

#[test]
fn duo_polling_pauses_during_review_and_refreshes_after_a_decision() {
    let mut app = app();
    app.tab = Tab::Tools;
    app.workspace.section = Section::Security;
    app.workspace.watch = workflows::ActiveWatch::duo(WatchTarget::selected(&app).unwrap());
    receive_duo(&mut app, vec![duo_request()]);
    let now = Instant::now();
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(5));
    app.connection.last_status = now;
    let _ = app.update(super::super::Message::Tick(now));
    assert!(
        !app.polling() && !app.busy(),
        "an unanswered request pauses polling"
    );
    app.workspace.duo.shown_at = Some(now - DUO_INPUT_GUARD);
    let _ = app.workflow(Event::Run(Action::Respond(0, false)));
    assert!(app.workspace.prepared.is_none());
    assert!(
        app.busy() && !app.polling(),
        "one click answers the request"
    );
    let reply = workflow_reply(&app, ResponsePayload::Message("Denied".into()));
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::Respond(0, false)),
        Arc::new(Ok(reply)),
    ));
    assert!(app.polling() && !app.busy());
    assert!(app.workspace.duo.result.is_none());
    assert!(app.workspace.prepared.is_none());
}

#[test]
fn duo_selection_and_section_changes_preserve_watch_but_hide_other_items_requests() {
    let mut app = app();
    app.workspace.section = Section::Security;
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    let bound = app.workspace.watch.duo_target().cloned().unwrap();
    app.request_state = RequestState::Idle;
    receive_duo(&mut app, vec![duo_request()]);
    let _ = app.workflow(Event::Section(Section::Recovery));
    assert!(app.workspace.watch.duo_target().is_some());
    assert_eq!(app.workspace.watch.duo_target(), Some(&bound));
    let _ = app.workflow(Event::Select(Choice {
        id: 8,
        label: "Other".into(),
    }));
    assert!(app.workspace.watch.duo_target().is_some());
    assert_eq!(app.workspace.watch.duo_target(), Some(&bound));
    assert!(app.workspace.duo_requests_for(&app).is_none());
    assert!(
        app.workspace
            .prepare(Action::Respond(0, false), &app)
            .is_err()
    );
}

fn totp(code: &str) -> ResponsePayload {
    ResponsePayload::Authenticator(AuthenticatorResponse {
        code: code.into(),
        expires_in: Some(30),
        counter: None,
        mode: "totp".into(),
    })
}

#[test]
fn otp_timeout_override_is_validated_and_scoped_to_codes() {
    let mut app = app();
    app.conf.clipboard.timeout = 9;
    for (input, expected) in [("", Some(9)), (" 255 ", Some(255))] {
        app.workspace.authenticator.otp_copy_timeout = input.into();
        let prepared = app.workspace.prepare(Action::ShowOtp(true), &app).unwrap();
        assert!(
            matches!(prepared.command, ServerCommand::Totp(TotpCommand::Show { copy_timeout, .. }) if copy_timeout == expected)
        );
        let passive = app.workspace.prepare(Action::WatchOtp, &app).unwrap();
        assert!(matches!(
            passive.command,
            ServerCommand::Totp(TotpCommand::Watch {
                copy_timeout: None,
                ..
            })
        ));
        assert!(!passive.command.extends_unlock());
    }
    for input in ["0", "-1", "256", "1.5", "seconds"] {
        app.workspace.authenticator.otp_copy_timeout = input.into();
        assert!(app.workspace.prepare(Action::ShowOtp(true), &app).is_err());
        assert!(app.workspace.prepare(Action::ShowOtp(false), &app).is_ok());
    }
}

#[test]
fn watch_copies_first_and_each_changed_code_once_without_extending_unlock() {
    let mut app = app();
    app.workspace.otp.copy = true;
    app.workspace.authenticator.otp_copy_timeout = "22".into();
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    assert!(app.polling() && !app.busy());
    let passive = app.workspace.prepare(Action::WatchOtp, &app).unwrap();
    assert!(matches!(
        passive.command,
        ServerCommand::Totp(TotpCommand::Watch {
            copy_timeout: None,
            ..
        })
    ));
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    assert!(
        app.busy() && !app.polling(),
        "a clipboard mutation must retain its completion"
    );
    let copied = app.workspace.prepare(Action::CopyWatchedOtp, &app).unwrap();
    assert!(matches!(
        copied.command,
        ServerCommand::Totp(TotpCommand::Watch {
            copy_timeout: Some(22),
            ..
        })
    ));
    assert!(!copied.command.extends_unlock());
    assert!(copied.command.is_mutation());
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::CopyWatchedOtp, totp("123456"));
    let serial = app.serial;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    assert_eq!(
        app.serial, serial,
        "unchanged codes must never request another copy"
    );
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("654321"));
    assert!(app.serial > serial);
    assert!(app.busy() && !app.polling());
}

#[test]
fn otp_copy_refetch_at_a_code_boundary_becomes_the_previous_code() {
    let mut app = app();
    app.workspace.otp.copy = true;
    app.workspace.authenticator.otp_copy_timeout = "10".into();
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::CopyWatchedOtp, totp("654321"));
    let serial = app.serial;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("654321"));
    assert_eq!(app.serial, serial);
    assert_eq!(app.workspace.otp.previous.expose(), "654321");
}

#[test]
fn watch_copy_cannot_start_with_zero_timeout_or_continue_after_focus_loss() {
    let mut app = app();
    app.workspace.otp.copy = true;
    app.workspace.authenticator.otp_copy_timeout = "0".into();
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    assert!(app.workspace.watch.otp_target().is_none() && !app.busy() && !app.polling());
    app.workspace.authenticator.otp_copy_timeout = "10".into();
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    app.request_state = RequestState::Idle;
    app.workspace.hide_secrets();
    let serial = app.serial;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    assert_eq!(app.serial, serial);
    assert!(app.workspace.result.is_none());
    assert!(app.workspace.otp.previous.is_empty());
}

#[test]
fn duo_replacement_confirmation_applies_only_to_push_enrollment() {
    let mut app = app();
    app.workspace.authenticator.activation = "synthetic activation".into();
    app.workspace.authenticator.replace_duo = true;
    let push = app.workspace.prepare(Action::EnrollDuo, &app).unwrap();
    assert!(push.confirmation.as_ref().unwrap().contains("replacing"));
    assert!(matches!(
        push.command,
        ServerCommand::Duo(DuoCommand::Enroll { replace: true, .. })
    ));
    let passcodes = app
        .workspace
        .prepare(Action::EnrollPasscodes, &app)
        .unwrap();
    assert!(!passcodes.confirmation.as_ref().unwrap().contains("replac"));
    assert!(matches!(
        passcodes.command,
        ServerCommand::Totp(TotpCommand::Duo { .. })
    ));
}

#[test]
fn duo_watch_interval_is_bounded_and_invalid_start_is_rejected() {
    let mut app = app();
    for valid in ["3", " 5 ", "60"] {
        app.workspace.authenticator.duo_interval = valid.into();
        assert!(app.workspace.authenticator.duo_interval_seconds().is_ok());
    }
    for invalid in ["", "0", "2", "61", "-5", "3.5", "five"] {
        app.workspace.authenticator.duo_interval = invalid.into();
        let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
        assert!(app.workspace.watch.duo_target().is_none());
        assert!(!app.polling() && !app.busy());
    }
}

#[test]
fn background_watch_uses_bound_target_and_pauses_for_confirmation() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    app.request_state = RequestState::Idle;
    app.workspace.authenticator.duo_interval = "12".into();
    let now = Instant::now();
    app.workspace.selected = Some(Choice {
        id: 8,
        label: "Other".into(),
    });
    app.tab = Tab::Vault;
    app.workspace.section = Section::Files;
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(11));
    let serial = app.serial;
    let _ = app.poll_tool_watches(now);
    assert_eq!(app.serial, serial);
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(12));
    let _ = app.poll_tool_watches(now);
    assert!(app.polling() && !app.busy());
    assert_eq!(app.workspace.inflight_target().unwrap().choice.id, 7);
    app.request_state = RequestState::Idle;
    let _ = complete_duo(&mut app, ResponsePayload::DuoRequests(vec![duo_request()]));
    assert!(app.workspace.duo_requests_for(&app).is_none());
    app.workspace.selected = Some(Choice {
        id: 7,
        label: "Work".into(),
    });
    assert!(app.workspace.duo_requests_for(&app).is_some());
    app.workspace.prepared = Some(
        app.workspace
            .prepare(Action::Respond(0, false), &app)
            .unwrap(),
    );
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(12));
    let serial = app.serial;
    let _ = app.poll_tool_watches(now);
    assert_eq!(app.serial, serial);
    assert!(!app.polling() && !app.busy());
}

#[test]
fn duo_cache_and_polling_reject_item_revision_and_session_changes() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    app.request_state = RequestState::Idle;
    receive_duo(&mut app, vec![duo_request()]);
    app.vault.items[0].revision += 1;
    assert!(app.workspace.duo_requests_for(&app).is_none());
    assert!(
        app.workspace
            .prepare(Action::Respond(0, false), &app)
            .is_err()
    );
    let _ = app.poll_tool_watches(Instant::now());
    assert!(app.workspace.watch.duo_target().is_none());
    assert!(app.workspace.duo.result.is_none());
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    app.request_state = RequestState::Idle;
    app.connection.session = Some("b".repeat(64));
    let _ = complete_duo(&mut app, ResponsePayload::DuoRequests(vec![duo_request()]));
    assert!(app.workspace.duo.result.is_none());
}

#[test]
fn duo_response_cache_binds_to_inflight_item_and_never_current_selection() {
    let mut app = app();
    let _ = app.workflow(Event::Run(Action::Requests));
    app.request_state = RequestState::Idle;
    app.workspace.selected = Some(Choice {
        id: 8,
        label: "Other".into(),
    });
    let _ = complete_duo(&mut app, ResponsePayload::DuoRequests(vec![duo_request()]));
    assert_eq!(
        app.workspace.duo.result.as_ref().unwrap().target.choice.id,
        7
    );
    assert!(app.workspace.duo_requests_for(&app).is_none());
    app.workspace.selected = Some(Choice {
        id: 7,
        label: "Work".into(),
    });
    assert_eq!(app.workspace.duo_requests_for(&app).unwrap().len(), 1);
}

#[test]
fn duo_notifications_deduplicate_fingerprints_and_ignore_expired_requests() {
    let mut state = State::default();
    let mut request = duo_request();
    assert!(state.observe_duo(&[request.clone()]));
    assert!(!state.observe_duo(&[request.clone()]));
    request.fingerprint = "changed-review-details".into();
    assert!(state.observe_duo(&[request.clone()]));
    assert!(!state.observe_duo(&[]));
    assert!(state.observe_duo(&[request.clone()]));
    request.expires_at = 0;
    assert!(!state.observe_duo(&[request]));
}

#[test]
fn duo_notification_problems_are_shown_and_sent_alerts_stay_quiet() {
    use crate::app::duo::notify::Delivery;
    let mut app = app();
    app.notice.clear();
    let _ = app.workflow(Event::NotificationFinished(Delivery::Sent));
    assert!(app.notice.is_empty());
    let _ = app.workflow(Event::NotificationFinished(Delivery::Unavailable(
        "Desktop notification command is unavailable.",
    )));
    assert_eq!(
        app.notice,
        "Desktop notification command is unavailable. Review Duo requests on the account."
    );
}

#[test]
fn trash_and_audit_use_readable_labels_and_preserve_finding_details() {
    let entry = password_manager::vault::TrashSummary {
        id: 9,
        name: "Deleted".into(),
        kind: ItemKind::ApiSecret,
        username: None,
        deleted: "2026-10-15T12:00:00.123456789+00:00".into(),
        has_totp: false,
    };
    let label = view::trash_label(&entry);
    assert!(label.contains("API secret"));
    // The same local-time form as the CLI (`YYYY-MM-DD HH:MM ZONE`).
    assert!(label.contains("2026-10-1"));
    assert!(!label.starts_with("9 ·"));
    assert!(!label.contains("123456789") && !label.contains("+00:00"));
    let label = password_manager::vault::AuditLabel {
        id: 7,
        name: "Work".into(),
        username: Some("alice".into()),
        password_changed: "2025-10-01 12:30".into(),
    };
    let rendered = view::report(&ResponsePayload::Audit(
        password_manager::vault::AuditReport {
            total: 1,
            healthy: 0,
            score: 0,
            weak: vec![label.clone()],
            stale: vec![label],
            reused: vec![],
            duplicates: vec![],
            missing_totp: vec![],
            breached: vec![],
            breach_error: None,
            unchecked: vec![],
        },
    ));
    assert!(rendered.contains("username: alice"));
    assert!(rendered.contains("last changed 2025-10-01 12:30"));
}

#[test]
fn automatic_copy_reloads_defaults_and_honors_external_disable() {
    let mut app = app();
    app.workspace.otp.copy = true;
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    assert!(app.busy() && !app.polling());
    let serial = app.serial;
    let mut conf = app.conf.clone();
    conf.clipboard.timeout = 0;
    let _ = app.update(super::super::Message::Finished(
        serial,
        Job::Reload(Then::CopyWatchedOtp(app.workspace.secret_epoch)),
        Arc::new(Ok(Reply::Configuration(conf))),
    ));
    assert_eq!(
        app.serial, serial,
        "a disabled copy must never launch a mutation"
    );
    assert!(!app.busy() && !app.polling());
    assert!(app.workspace.watch.otp_target().is_some());
    assert!(!app.workspace.otp.copy);
    assert!(app.notice.contains("timeout is zero"));
}

#[test]
fn automatic_copy_uses_reloaded_timeout_and_cannot_survive_focus_loss() {
    let mut app = app();
    app.workspace.otp.copy = true;
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    let mut conf = app.conf.clone();
    conf.clipboard.timeout = 44;
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Reload(Then::CopyWatchedOtp(app.workspace.secret_epoch)),
        Arc::new(Ok(Reply::Configuration(conf.clone()))),
    ));
    assert!(app.busy() && !app.polling());
    let prepared = app.workspace.prepare(Action::CopyWatchedOtp, &app).unwrap();
    assert!(matches!(
        prepared.command,
        ServerCommand::Totp(TotpCommand::Watch {
            copy_timeout: Some(44),
            ..
        })
    ));
    // Complete that mutation, observe another code, then leave the window during
    // its defaults preflight. The read may finish; the next copy must not start.
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::CopyWatchedOtp, totp("123456"));
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("654321"));
    let serial = app.serial;
    let _ = app.update(super::super::Message::HideSecrets);
    let _ = app.update(super::super::Message::Finished(
        serial,
        Job::Reload(Then::CopyWatchedOtp(app.workspace.secret_epoch)),
        Arc::new(Ok(Reply::Configuration(conf))),
    ));
    assert_eq!(app.serial, serial);
    assert!(!app.busy() && !app.polling() && app.workspace.watch.otp_target().is_none());
    assert!(app.workspace.result.is_none());
}

#[test]
fn duo_revision_conflict_stops_background_watch_and_discards_requests() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    receive_duo(&mut app, vec![duo_request()]);
    let mut response = RpcResponse::message(ResponseCode::Conflict, "item revision changed");
    response.session_id = app.connection.session.clone();
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::Requests),
        Arc::new(Ok(server_reply(response))),
    ));
    assert!(app.workspace.watch.duo_target().is_none());
    assert!(app.workspace.duo.result.is_none());
    assert!(app.workspace.prepared.is_none());
}

#[test]
fn zero_timeout_copy_actions_cannot_fall_back_to_revealing_or_consuming_codes() {
    let mut app = app();
    app.conf.clipboard.timeout = 0;
    assert!(app.workspace.prepare(Action::ShowOtp(true), &app).is_err());
    assert!(app.workspace.prepare(Action::ShowOtp(false), &app).is_ok());
    app.workspace.authenticator.otp_copy_timeout = "20".into();
    assert!(app.workspace.prepare(Action::ShowOtp(true), &app).is_ok());
}

#[test]
fn pending_duo_request_stays_reviewable_across_refresh_ticks_and_status_checks() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    let reply = workflow_reply(&app, ResponsePayload::DuoRequests(vec![duo_request()]));
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::Requests),
        Arc::new(Ok(reply)),
    ));
    app.workspace.authenticator.code = "123".into();
    let serial = app.serial;
    let now = Instant::now();
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(60));
    for seconds in [5, 10, 20, 60, 120] {
        let tick = now + Duration::from_secs(seconds);
        app.connection.last_status = tick;
        let _ = app.update(super::super::Message::Tick(tick));
        assert_eq!(
            app.serial, serial,
            "automatic fetch must not replace a request under review"
        );
        assert!(!app.busy() && !app.polling());
        assert_eq!(
            app.workspace.duo_requests_for(&app).unwrap()[0].id,
            "request-1"
        );
        assert_eq!(app.workspace.authenticator.code.expose(), "123");
    }
    // Pausing Duo refresh must not pause detection of vault locks or switches.
    app.connection.last_status = now - Duration::from_secs(2);
    let _ = app.update(super::super::Message::Tick(now));
    assert!(app.polling() && !app.busy());
    let reply = workflow_reply(
        &app,
        ResponsePayload::Status(password_manager::protocol::ServerStatus::new(false, None)),
    );
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Status,
        Arc::new(Ok(reply)),
    ));
    let reviewed = app
        .workspace
        .prepare(Action::Respond(0, true), &app)
        .unwrap();
    assert!(matches!(reviewed.command,
        ServerCommand::Duo(DuoCommand::Respond { ref request_id, ref fingerprint, .. })
            if request_id == "request-1" && fingerprint == "reviewed-fingerprint"
    ));
}

#[test]
fn manual_duo_refresh_still_replaces_a_paused_review_and_resumes_monitoring() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    app.request_state = RequestState::Idle;
    receive_duo(&mut app, vec![duo_request()]);
    assert!(app.workspace.duo_review_pending(&app));
    let _ = app.workflow(Event::Run(Action::Requests));
    assert!(app.polling() && !app.busy());
    let reply = workflow_reply(&app, ResponsePayload::DuoRequests(vec![]));
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::Requests),
        Arc::new(Ok(reply)),
    ));
    assert!(!app.workspace.duo_review_pending(&app));
    assert!(app.workspace.duo_requests_for(&app).unwrap().is_empty());
    let now = Instant::now();
    app.connection.last_status = now;
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(5));
    let _ = app.update(super::super::Message::Tick(now));
    assert!(app.polling() && !app.busy());
}

#[test]
fn expired_duo_request_resumes_fetching_without_extending_its_deadline() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    app.request_state = RequestState::Idle;
    let mut expired = duo_request();
    expired.expires_at = 0;
    receive_duo(&mut app, vec![expired]);
    assert!(!app.workspace.duo_review_pending(&app));
    assert!(
        app.workspace
            .prepare(Action::Respond(0, false), &app)
            .is_err()
    );
    let now = Instant::now();
    app.connection.last_status = now;
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(5));
    let _ = app.update(super::super::Message::Tick(now));
    assert!(app.polling() && !app.busy());
    assert_eq!(
        app.workspace.duo.result.as_ref().unwrap().requests[0].expires_at,
        0
    );
}

#[test]
fn otp_watch_results_bind_to_the_prepared_account_even_if_selection_changes() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    app.request_state = RequestState::Idle;
    let mut other = app.vault.items[0].clone();
    other.id = 8;
    app.vault.items.push(other);
    app.workspace.selected = Some(Choice {
        id: 8,
        label: "Other account".into(),
    });
    let now = Instant::now();
    app.workspace
        .watch
        .set_last_poll(now - Duration::from_secs(2));
    let _ = app.poll_tool_watches(now);
    assert_eq!(app.workspace.inflight_target().unwrap().choice.id, 7);
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::WatchOtp, totp("123456"));
    assert_eq!(
        app.workspace.otp.result_target.as_ref().unwrap().choice.id,
        7
    );
    assert!(app.workspace.otp_result_for(&app).is_none());
}

#[test]
fn tools_results_and_options_are_separate_without_discarding_a_reviewed_result() {
    let mut app = app();
    app.workspace.section = Section::Audit;
    app.workspace
        .deliver(ResponsePayload::Message("Audit done".into()));
    assert!(app.workspace.show_results);
    let _ = app.workflow(Event::ShowResults(false));
    assert!(!app.workspace.show_results);
    assert!(app.workspace.result.is_some());
    let _ = app.workflow(Event::ShowResults(true));
    assert!(app.workspace.show_results);
    let _ = app.workflow(Event::Section(Section::Trash));
    assert!(!app.workspace.show_results);
    assert!(app.workspace.result.is_none());
}

#[test]
fn direct_file_tool_selection_opens_the_requested_task_and_clears_old_credentials() {
    let mut app = app();
    app.workspace.credentials.password = "temporary password".into();
    let _ = app.workflow(Event::FileOperation(FileOperation::Import));
    assert_eq!(app.workspace.section, Section::Files);
    assert_eq!(app.workspace.files.file_operation, FileOperation::Import);
    assert!(app.workspace.credentials.password.is_empty());
}

#[test]
fn onboarding_import_targets_a_new_vault_when_no_vault_is_unlocked() {
    let mut app = app();
    app.connection.session = None;
    let _ = app.workflow(Event::FileOperation(FileOperation::Import));
    assert!(app.workspace.files.import_new);
    assert_eq!(app.workspace.section, Section::Files);
}

#[test]
fn empty_health_assessment_has_no_numeric_score() {
    let mut assessment = password_manager::vault::AuditReport {
        total: 0,
        healthy: 0,
        score: 100,
        weak: vec![],
        stale: vec![],
        reused: vec![],
        duplicates: vec![],
        missing_totp: vec![],
        breached: vec![],
        unchecked: vec![],
        breach_error: None,
    };
    let rendered = view::report(&ResponsePayload::Audit(assessment.clone()));
    assert!(rendered.contains("No passwords to assess"));
    assert!(!rendered.contains("100") && !rendered.contains("0 of 0"));
    assessment.total = 2;
    assessment.healthy = 1;
    assessment.score = 50;
    let rendered = view::report(&ResponsePayload::Audit(assessment));
    assert!(rendered.contains("50/100"));
    assert!(rendered.contains("1 of 2"));
}

#[test]
fn operation_lookup_is_read_only_available_while_locked_and_preserves_pending_review() {
    let mut app = app();
    app.connection.session = None;
    app.recovery = Recovery::AwaitingOutcome("desktop-pending".into());
    app.workspace.utilities.operation_id = "cli-operation_123".into();
    let prepared = app
        .workspace
        .prepare(Action::OperationStatus, &app)
        .unwrap();
    assert!(
        matches!(&prepared.command, ServerCommand::OperationStatus(id) if id == "cli-operation_123")
    );
    assert!(!prepared.command.is_mutation());
    assert!(prepared.session.is_none());
    assert!(prepared.revision.is_none());
    assert!(prepared.confirmation.is_none());
    let _ = app.complete(
        Job::Workflow(Action::OperationStatus),
        Reply::Server {
            response: Box::new(RpcResponse::success(ResponsePayload::Operation(
                password_manager::protocol::OperationReceipt {
                    operation_id: "cli-operation_123".into(),
                    state: password_manager::protocol::OperationState::Committed,
                    revision: Some(42),
                },
            ))),
            vaults: vec![],
            pending: vec!["desktop-pending".into()],
        },
    );
    assert_eq!(
        app.recovery.id().map(String::as_str),
        Some("desktop-pending")
    );
    let output = view::report(app.workspace.result.as_ref().unwrap());
    assert!(output.contains("cli-operation_123"));
    assert!(output.contains("Committed"));
    assert!(output.contains("42"));
    for invalid in ["", "bad id", "../id", &"a".repeat(129)] {
        app.workspace.utilities.operation_id = invalid.into();
        assert!(
            app.workspace
                .prepare(Action::OperationStatus, &app)
                .is_err()
        );
    }
}

#[test]
fn every_public_cli_command_has_an_entry_in_the_desktop_feature_map() {
    use clap::CommandFactory;
    let map = include_str!("../../../docs/gui-cli-parity.md");
    for command in password_manager::cli::Cli::command().get_subcommands() {
        if !command.is_hide_set() {
            assert!(
                map.contains(&format!("`{}`", command.get_name())),
                "Document and implement desktop support for {}",
                command.get_name()
            );
        }
    }
}

#[test]
fn duo_decisions_are_ignored_until_new_requests_have_been_visible_briefly() {
    let mut app = app();
    receive_duo(&mut app, vec![duo_request()]);
    let serial = app.serial;
    let _ = app.workflow(Event::Run(Action::Respond(0, false)));
    assert_eq!(
        app.serial, serial,
        "a click right after requests appear is ignored"
    );
    assert!(!app.busy() && app.notice.contains("just appeared"));
    // An identical refresh keeps the review time; a changed list restarts it.
    let shown = Instant::now() - DUO_INPUT_GUARD;
    app.workspace.duo.shown_at = Some(shown);
    receive_duo(&mut app, vec![duo_request()]);
    assert_eq!(app.workspace.duo.shown_at, Some(shown));
    let mut other = duo_request();
    other.fingerprint = "different-fingerprint".into();
    receive_duo(&mut app, vec![other]);
    assert!(app.workspace.duo.shown_at.unwrap() > shown);
    app.workspace.duo.shown_at = Some(shown);
    let _ = app.workflow(Event::Run(Action::Respond(0, false)));
    assert!(app.busy(), "after the pause, one click answers");
}

#[test]
fn plain_text_reports_never_copy_secret_or_code_values() {
    assert!(
        !view::report(&ResponsePayload::Secret("revealed-synthetic-secret".into()))
            .contains("revealed-synthetic-secret")
    );
    assert!(!view::report(&totp("123456")).contains("123456"));
}

#[test]
fn a_watched_totp_code_is_fetched_again_only_shortly_before_it_changes() {
    let mut app = app();
    app.tab = Tab::Tools;
    app.workspace.section = Section::Security;
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    assert!(app.polling(), "the first code is fetched at once");
    app.request_state = RequestState::Idle;
    let code = |expires_in| {
        ResponsePayload::Authenticator(AuthenticatorResponse {
            code: "123456".into(),
            expires_in: Some(expires_in),
            counter: None,
            mode: "totp".into(),
        })
    };
    let _ = complete_otp(&mut app, Action::WatchOtp, code(30));
    assert!(app.workspace.otp_result_for(&app).is_some());

    // Shown for 15 seconds: the code is fetched again one second before that.
    let sent = Instant::now();
    app.workspace.watch.set_last_poll(sent);
    for elapsed in [1, 5, 13] {
        let serial = app.serial;
        let _ = app.poll_tool_watches(sent + Duration::from_secs(elapsed));
        assert_eq!(app.serial, serial, "no request {elapsed} s after the reply");
    }
    let _ = app.poll_tool_watches(sent + Duration::from_secs(14));
    assert!(app.polling());

    // A code about to expire is fetched again right after it changes.
    app.request_state = RequestState::Idle;
    let _ = complete_otp(&mut app, Action::WatchOtp, code(3));
    let sent = Instant::now();
    app.workspace.watch.set_last_poll(sent);
    let serial = app.serial;
    let _ = app.poll_tool_watches(sent + Duration::from_secs(1));
    assert_eq!(app.serial, serial);
    let _ = app.poll_tool_watches(sent + Duration::from_secs(2));
    assert!(app.polling());

    // Until a reply says how long the code lasts, the watch asks every second.
    app.request_state = RequestState::Idle;
    let sent = Instant::now();
    app.workspace.watch.set_last_poll(sent);
    let _ = app.poll_tool_watches(sent + Duration::from_secs(1));
    assert!(app.polling());
}

#[test]
fn only_one_watch_runs_and_starting_one_ends_the_other() {
    let mut app = app();
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    assert!(app.workspace.watch.otp_target().is_some());
    app.request_state = RequestState::Idle;
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, true));
    assert!(app.workspace.watch.otp_target().is_none());
    assert_eq!(app.workspace.watch.duo_target().unwrap().choice.id, 7);
    app.request_state = RequestState::Idle;
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, true));
    assert!(app.workspace.watch.duo_target().is_none());
    assert!(app.workspace.watch.otp_target().is_some());
    // Turning a watch off that is not running leaves the other alone.
    let _ = app.workflow(Event::Toggle(Toggle::WatchDuo, false));
    assert!(app.workspace.watch.otp_target().is_some());
    let _ = app.workflow(Event::Toggle(Toggle::WatchOtp, false));
    assert!(!app.workspace.watch.is_active());
}

#[test]
fn a_reply_applies_only_to_the_request_context_it_was_sent_with() {
    let mut app = app();
    let _ = app.workflow(Event::Run(Action::Requests));
    let sent = app.serial;
    assert_eq!(app.workspace.inflight_target().unwrap().choice.id, 7);
    // Another action, or a newer request, cannot claim this context.
    assert!(app.workspace.landed(sent, Action::History).is_none());
    let _ = app.workflow(Event::Run(Action::Requests));
    assert!(app.workspace.landed(sent + 1, Action::Requests).is_none());
    let _ = app.workflow(Event::Run(Action::Requests));
    assert!(app.workspace.landed(app.serial, Action::Requests).is_some());
    assert!(app.workspace.inflight.is_none(), "a context is used once");

    // Ending Duo or history work forgets a request of that kind only.
    let _ = app.workflow(Event::Run(Action::Requests));
    app.workspace.clear_history();
    assert!(app.workspace.inflight.is_some());
    app.workspace.reset_duo();
    assert!(app.workspace.inflight.is_none());
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(Action::Requests),
        Arc::new(Ok(workflow_reply(
            &app,
            ResponsePayload::DuoRequests(vec![duo_request()]),
        ))),
    ));
    assert!(
        app.workspace.duo.result.is_none(),
        "a reply without its context is never shown"
    );
}

fn storage_status(
    format: password_manager::types::StorageFormat,
    recovery_copy: bool,
) -> password_manager::vault::StorageStatus {
    password_manager::vault::StorageStatus {
        vault_file: "synthetic.enc".into(),
        format,
        frames: 3,
        footprint_bytes: 4096,
        recovery_copy,
    }
}

#[test]
fn storage_changes_reverify_the_vault_credentials_and_explain_the_change() {
    use password_manager::types::{StorageCommand, StorageFormat};
    let fresh = app;
    let mut app = fresh();
    // Reading the format needs only the session, and no confirmation.
    let status = app.workspace.prepare(Action::StorageStatus, &app).unwrap();
    assert!(status.confirmation.is_none());
    assert!(!status.command.is_mutation());
    assert!(matches!(
        status.command,
        ServerCommand::Storage(StorageCommand::Status)
    ));

    app.workspace.storage = Some(storage_status(StorageFormat::SingleFile, false));
    assert_eq!(
        app.workspace
            .prepare(Action::MigrateStorage, &app)
            .err()
            .as_deref(),
        Some("Enter a password or choose a key file.")
    );
    assert!(app.workspace.prepare(Action::CompactStorage, &app).is_err());
    assert!(
        app.workspace
            .prepare(Action::DiscardStorageRecovery, &app)
            .is_err()
    );
    app.workspace.credentials.password = "synthetic master".into();
    let migrate = app.workspace.prepare(Action::MigrateStorage, &app).unwrap();
    let explained = migrate.confirmation.as_deref().unwrap();
    assert!(explained.contains("cloud sync") && explained.contains("Older releases"));
    assert!(Action::MigrateStorage.dangerous(false));
    // A re-entered password is never confirmed twice, unlike a new one.
    assert!(matches!(
        &migrate.command,
        ServerCommand::Storage(StorageCommand::Migrate {
            key: password_manager::types::PasswordType::Password(value)
        }) if value == "synthetic master"
    ));
    assert!(migrate.command.is_mutation());
    // Sending wipes the typed password from the form.
    let _ = app.execute_workflow(migrate);
    assert!(app.workspace.credentials.password.is_empty());
    assert!(app.busy());

    let mut app = fresh();
    app.workspace.storage = Some(storage_status(StorageFormat::Transaction, true));
    app.workspace.credentials.use_key = true;
    app.workspace.credentials.key_path = absolute("synthetic-vault.key").unwrap();
    assert!(
        app.workspace
            .prepare(Action::MigrateStorage, &app)
            .err()
            .unwrap()
            .contains("already")
    );
    assert!(
        app.workspace
            .prepare(Action::CompactStorage, &app)
            .unwrap()
            .confirmation
            .is_none()
    );
    let discard = app
        .workspace
        .prepare(Action::DiscardStorageRecovery, &app)
        .unwrap();
    assert!(Action::DiscardStorageRecovery.dangerous(false));
    assert!(matches!(
        &discard.command,
        ServerCommand::Storage(StorageCommand::DiscardRecovery {
            key: password_manager::types::PasswordType::Key(_)
        })
    ));

    app.connection.session = None;
    for action in [
        Action::StorageStatus,
        Action::MigrateStorage,
        Action::CompactStorage,
        Action::DiscardStorageRecovery,
    ] {
        assert_eq!(
            app.workspace.prepare(action, &app).err().as_deref(),
            Some("Unlock a vault first."),
            "{action:?}"
        );
    }
}

/// Deliver `response` to the request in flight the way the event loop does.
fn finish(app: &mut App, action: Action, response: RpcResponse) {
    let _ = app.update(super::super::Message::Finished(
        app.serial,
        Job::Workflow(action),
        Arc::new(Ok(server_reply(response))),
    ));
}

#[test]
fn storage_status_is_shown_in_the_form_and_refreshed_after_changes() {
    use password_manager::types::StorageFormat;
    let mut app = app();
    app.tab = Tab::Tools;
    app.workspace.section = Section::Security;
    // Choosing the storage form loads the current format.
    let serial = app.serial;
    let _ = app.workflow(Event::VaultOperation(VaultOperation::Storage));
    assert!(app.serial > serial);
    assert!(matches!(
        app.workspace
            .inflight
            .as_ref()
            .map(|inflight| inflight.action),
        Some(Action::StorageStatus)
    ));
    let mut response = RpcResponse::success(ResponsePayload::Storage(storage_status(
        StorageFormat::Transaction,
        true,
    )));
    response.session_id = app.connection.session.clone();
    finish(&mut app, Action::StorageStatus, response);
    assert_eq!(
        app.workspace.storage,
        Some(storage_status(StorageFormat::Transaction, true))
    );
    // Shown in place: the result pane is left alone.
    assert!(!app.workspace.show_results);
    assert!(app.workspace.result.is_none());

    // A completed change reports its message and reloads the status.
    let mut response = RpcResponse::success(ResponsePayload::Message(
        "Pre-migration recovery copy deleted.".into(),
    ));
    response.session_id = app.connection.session.clone();
    finish(&mut app, Action::DiscardStorageRecovery, response);
    assert!(app.notice.contains("recovery copy deleted"));
    assert!(app.workspace.storage.is_none());
    assert!(matches!(
        app.workspace
            .inflight
            .as_ref()
            .map(|inflight| inflight.action),
        Some(Action::StorageStatus)
    ));

    // A status from another session is not shown, and locking forgets it.
    let mut response = RpcResponse::success(ResponsePayload::Storage(storage_status(
        StorageFormat::SingleFile,
        false,
    )));
    response.session_id = Some("b".repeat(64));
    app.workspace.inflight = None;
    finish(&mut app, Action::StorageStatus, response);
    assert_ne!(
        app.workspace.storage,
        Some(storage_status(StorageFormat::SingleFile, false))
    );
    app.workspace.storage = Some(storage_status(StorageFormat::SingleFile, false));
    app.workspace.clear_vault();
    assert!(app.workspace.storage.is_none());
}
