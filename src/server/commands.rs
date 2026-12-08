use super::outcome::{
    respond, respond_domain_error, respond_domain_error_with_context, respond_failed,
    respond_failure, respond_ok,
};
use super::*;
use crate::vault::unlock_selected_vault;

/// Installs an unlocked vault, then purges expired trash best-effort. Unlock
/// succeeds even when the purge cannot be saved; the failure (or uncertain
/// durability of a committed purge) is reported as a status warning instead.
pub(super) fn install_unlocked(
    state: &ConnectionState,
    session: &mut VaultSession,
    vault: Vault,
    credentials: VaultCredentials,
) -> Result<(), crate::vault::VaultError> {
    session.install(vault, credentials)?;
    let days = state.trash_retention_days;
    let warning = session
        .with_unlocked(|vault, credentials| vault.purge_expired_trash(days, credentials))
        .err()
        .map(|error| {
            if error.committed() {
                format!("Expired trash was purged, but the save may not be durable: {error}")
            } else {
                format!("Could not purge expired trash: {error}")
            }
        });
    if session.is_locked() {
        return Err(crate::vault::VaultError::Locked);
    }
    *state.background_error.blocking_lock() = warning;
    Ok(())
}

/// Refuses an attempt while the shared throttle is waiting.
fn throttled(state: &ConnectionState, reply: &mut Option<RpcResponse>) -> bool {
    let wait = state
        .unlock_throttle
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .wait(std::time::Instant::now());
    if let Some(seconds) = wait {
        respond_failure(
            &format!("Too many incorrect attempts. Try again in {seconds} seconds."),
            reply,
        );
    }
    wait.is_some()
}

/// Records whether a password-checked attempt succeeded.
fn record_attempt(state: &ConnectionState, succeeded: bool) {
    let mut throttle = state
        .unlock_throttle
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if succeeded {
        throttle.succeeded();
    } else {
        throttle.failed(std::time::Instant::now());
    }
}

fn handle_command(
    reply: &mut Option<RpcResponse>,
    state: ConnectionState,
    msg: ServerCommand,
    session: &mut VaultSession,
    effect: &mut CommandEffect,
) {
    if state.stopping.load(Ordering::Acquire) {
        let mut msg = msg;
        msg.zeroize();
        respond_failure("Server is stopping.", reply);
        return;
    }
    match msg {
        ServerCommand::Kill => {
            if !session.is_locked()
                && let Err(error) = lock_session(session)
            {
                respond_failed("Could not stop server safely", &error, reply);
                return;
            }
            state.stopping.store(true, Ordering::Release);
            respond("Server stopped.", reply);
            *effect = CommandEffect::StopServer;
        }
        ServerCommand::Lock(send) => {
            let was_locked = session.is_locked();
            match lock_session(session) {
                Ok(()) => {
                    *state.background_error.blocking_lock() = None;
                    if send {
                        respond(
                            if was_locked {
                                "Vault is already locked."
                            } else {
                                "Vault locked."
                            },
                            reply,
                        );
                    }
                }
                Err(error) => {
                    let message = format!("Vault locked with a cleanup warning: {error}");
                    *state.background_error.blocking_lock() = Some(message.clone());
                    if send {
                        respond_domain_error_with_context(&error, &message, reply);
                    }
                }
            }
        }
        ServerCommand::Unlock(mut info) => {
            if !session.is_locked() {
                info.zeroize();
                respond_failure(
                    "A vault is already unlocked. Lock it before unlocking another one.",
                    reply,
                );
                return;
            }
            if throttled(&state, reply) {
                info.zeroize();
                return;
            }
            let mut credentials = VaultCredentials::from(info.key);
            let result = unlock_selected_vault(&mut credentials, info.vault_file.as_deref())
                .and_then(|vault| install_unlocked(&state, session, vault, credentials));
            record_attempt(&state, result.is_ok());
            match result {
                Ok(()) => {
                    state
                        .inactivity_timeout
                        .store(info.timeout, Ordering::Release);
                    respond("Vault unlocked.", reply);
                }
                Err(error) => respond_failed("Unlock failed", &error, reply),
            }
        }
        ServerCommand::SshDecision { id, allow } => {
            // Only a request from this unlock session can be answered here.
            if state
                .ssh_approvals
                .decide(&id, session.session_id().as_deref(), |_, _| allow)
            {
                respond(
                    if allow {
                        "SSH signature allowed."
                    } else {
                        "SSH signature refused."
                    },
                    reply,
                );
            } else {
                respond_failure("That SSH request is no longer waiting.", reply);
            }
        }
        ServerCommand::PasskeyVerification { .. } => respond_failure(
            "Passkey confirmations are handled outside the vault worker",
            reply,
        ),
        ServerCommand::PasskeyDecision { id, secret } => {
            if session.is_locked() {
                respond_failure(crate::protocol::VAULT_LOCKED, reply);
                return;
            }
            // Only a request from this unlock session can be answered here.
            let current = session.session_id();
            if !state.passkey_approvals.waiting(&id, current.as_deref()) {
                respond_failure("That passkey request is no longer waiting.", reply);
                return;
            }
            let Some(secret) = secret else {
                state
                    .passkey_approvals
                    .decide(&id, current.as_deref(), false);
                respond("Passkey request refused.", reply);
                return;
            };
            // Same slowdown as wrong master passwords.
            if throttled(&state, reply) {
                return;
            }
            let confirmed = session.confirms_person(&crate::file::data_dir(), secret.expose());
            record_attempt(&state, confirmed);
            if !confirmed {
                respond_failure("That master password or passkey PIN is incorrect.", reply);
            } else if state
                .passkey_approvals
                .decide(&id, current.as_deref(), true)
            {
                respond("Passkey request confirmed.", reply);
            } else {
                respond_failure("That passkey request is no longer waiting.", reply);
            }
        }
        ServerCommand::SetPasskeyPin(pin) => {
            match session.set_passkey_pin(
                &crate::file::data_dir(),
                pin.as_ref().map(crate::secret::SecretString::expose),
            ) {
                Ok(()) if pin.is_some() => respond("Passkey PIN set.", reply),
                Ok(()) => respond("Passkey PIN removed.", reply),
                Err(error) => respond_failure(&error, reply),
            }
        }
        ServerCommand::Status => respond_failure(
            "Status is answered from published state outside the vault worker",
            reply,
        ),
        ServerCommand::Cloud(_) => {
            respond_failure("Sync commands are handled outside the vault worker", reply)
        }
        ServerCommand::OperationStatus(_) => {
            respond_failure("Operation status is resolved by the vault worker.", reply)
        }
        ServerCommand::New(key) => {
            if !session.is_locked()
                && let Err(error) = lock_session(session)
            {
                respond_domain_error(&error, reply);
                return;
            }
            let mut credentials = VaultCredentials::from(key);
            let mut created = None;
            match create_vault(&mut created, &mut credentials, false) {
                // The created file, so the client names and opens exactly it.
                Ok(vault_file) => {
                    if let Some(mut vault) = created {
                        let warning = new_vault_storage(&mut vault, &credentials);
                        vault.zeroize();
                        if warning.is_some() {
                            *state.background_error.blocking_lock() = warning;
                        }
                    }
                    credentials.zeroize();
                    respond_ok(
                        ResponsePayload::Vault(crate::protocol::VaultReference { vault_file }),
                        reply,
                    )
                }
                Err(error) => respond_domain_error(&error, reply),
            }
        }
        ServerCommand::CreateAndOpen { key, timeout } => {
            if !session.is_locked()
                && let Err(error) = lock_session(session)
            {
                respond_domain_error(&error, reply);
                return;
            }
            let mut credentials = VaultCredentials::from(key);
            let mut created = None;
            match create_vault(&mut created, &mut credentials, false) {
                Ok(vault_file) => {
                    let warning = created
                        .as_mut()
                        .and_then(|vault| new_vault_storage(vault, &credentials));
                    let opened = created
                        .ok_or(crate::vault::VaultError::Locked)
                        .and_then(|vault| install_unlocked(&state, session, vault, credentials));
                    if opened.is_ok() {
                        state.inactivity_timeout.store(timeout, Ordering::Release);
                    }
                    if warning.is_some() {
                        *state.background_error.blocking_lock() = warning;
                    }
                    respond_ok(
                        ResponsePayload::CreatedVault(crate::protocol::CreatedVault {
                            vault_file,
                            session_id: session.session_id(),
                            open_error: opened.err().map(|error| error.to_string()),
                        }),
                        reply,
                    );
                }
                Err(error) => respond_domain_error(&error, reply),
            }
        }
        ServerCommand::Storage(command) => storage_command(&state, session, command, reply),
        ServerCommand::Delete(Target::Vault {
            mut key,
            keep_key,
            vault_file,
        }) => {
            if throttled(&state, reply) {
                key.zeroize();
                return;
            }
            if let Err(error) = lock_session(session) {
                respond_domain_error(&error, reply);
                return;
            }
            match delete_vault(key, keep_key, vault_file.as_deref()) {
                Ok(()) => {
                    record_attempt(&state, true);
                    respond("Vault deleted.", reply)
                }
                Err(error) => {
                    record_attempt(&state, false);
                    respond_domain_error(&error, reply)
                }
            }
        }
        ServerCommand::RestoreBackup(mut request) => {
            if !session.is_locked() {
                respond_failure("Lock the current vault before restoring a backup.", reply);
            } else {
                match restore_encrypted_backup(&request.path, &mut request.key_pass) {
                    Ok(filename) => respond_ok(
                        ResponsePayload::Vault(crate::protocol::VaultReference {
                            vault_file: filename,
                        }),
                        reply,
                    ),
                    Err(error) => respond_failed("Backup restore failed", &error, reply),
                }
            }
            request.zeroize();
        }
        ServerCommand::Import(args) if args.new => {
            let result = if args.preview {
                Vault::default().import_with_options(
                    args.path,
                    args.conflicts,
                    true,
                    None,
                    args.password_history_limit,
                    &mut ServerInfo::default(),
                )
            } else {
                if !session.is_locked()
                    && let Err(error) = lock_session(session)
                {
                    respond_domain_error(&error, reply);
                    return;
                }
                let Some(key) = args.key_pass else {
                    respond_failure(
                        "A password or key is required for a new imported vault.",
                        reply,
                    );
                    return;
                };
                let mut credentials = VaultCredentials::from(key);
                let mut vault = None;
                create_vault(&mut vault, &mut credentials, false).and_then(|vault_file| {
                    let mut report = vault
                        .as_mut()
                        .ok_or(crate::vault::VaultError::Locked)?
                        .import_with_options(
                            args.path,
                            args.conflicts,
                            false,
                            args.review.as_deref(),
                            args.password_history_limit,
                            &mut credentials,
                        )?;
                    // The created file, so the client selects exactly it.
                    report.vault_file = Some(vault_file);
                    Ok(report)
                })
            };
            match result {
                Ok(report) => respond_ok(ResponsePayload::ImportReport(report), reply),
                Err(error) => respond_failed("Import failed", &error, reply),
            }
        }
        mut msg => {
            if session.is_locked() {
                msg.zeroize();
                respond_failure(crate::protocol::VAULT_LOCKED, reply);
                return;
            }
            // A passkey response reports user verification only after the
            // person confirmed this site in this unlock session.
            if let ServerCommand::BrowserPasskeyCreate {
                origin,
                verification,
                verified,
                ..
            }
            | ServerCommand::BrowserPasskeyGet {
                origin,
                verification,
                verified,
                ..
            } = &mut msg
                && let Some(token) = verification.take()
            {
                *verified =
                    state
                        .passkey_approvals
                        .redeem(&token, origin, session.session_id().as_deref());
                if !*verified {
                    respond_failure("The passkey confirmation expired; try again.", reply);
                    return;
                }
            }
            if let Err(error) = session.with_unlocked(|vault, key| {
                *effect = crate::operations::execute_unlocked(
                    reply,
                    msg,
                    vault,
                    key,
                    state.password_history_limit,
                )
                .into();
                Ok(())
            }) {
                crate::operations::report_beside_result(&error, reply);
            }
        }
    }
}
/// The configured format for vaults this desktop creates, read when one is
/// created (so changing it needs no restart). Never writes the file; an
/// unreadable configuration means the single-file default.
fn configured_new_vault_storage() -> crate::types::StorageFormat {
    new_vault_storage_at(&crate::file::config_dir().join("config.toml"))
}
pub(super) fn new_vault_storage_at(path: &std::path::Path) -> crate::types::StorageFormat {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| toml::from_str::<crate::config::Config>(&text).ok())
        .map(|config| config.storage.new_vaults)
        .unwrap_or_default()
}

/// Apply `storage.new_vaults` to a vault that was just created durably as a
/// single file. A new vault has nothing to recover, so the pre-migration copy
/// is removed at once. Creation already succeeded, so a failure here leaves a
/// working vault (single-file, or migrated with uncertain durability) and is
/// returned as a status warning instead of failing the creation.
fn new_vault_storage(vault: &mut Vault, credentials: &VaultCredentials) -> Option<String> {
    if configured_new_vault_storage() != crate::types::StorageFormat::Transaction {
        return None;
    }
    vault
        .migrate_storage(credentials)
        .and_then(|()| vault.discard_storage_recovery().map(drop))
        .err()
        .map(|error| {
            format!(
                "The new vault was created, but switching it to transaction storage failed: {error}"
            )
        })
}

/// Storage format management (docs/storage-log.md). Migration and discarding
/// the recovery copy cannot be undone, so they first re-verify the person
/// against the unlocked session, with the same throttle as unlocking.
fn storage_command(
    state: &ConnectionState,
    session: &mut VaultSession,
    mut command: crate::types::StorageCommand,
    reply: &mut Option<RpcResponse>,
) {
    use crate::types::StorageCommand;
    if session.is_locked() {
        command.zeroize();
        respond_failure(crate::protocol::VAULT_LOCKED, reply);
        return;
    }
    if let StorageCommand::Migrate { key } | StorageCommand::DiscardRecovery { key } = &mut command
    {
        if throttled(state, reply) {
            key.zeroize();
            return;
        }
        let confirmed = session.confirms_credentials(key);
        key.zeroize();
        record_attempt(state, confirmed);
        if !confirmed {
            respond_failure(
                "That master password or key file does not open the unlocked vault; nothing \
                 was changed.",
                reply,
            );
            return;
        }
    }
    let context = match &command {
        StorageCommand::Status => "Could not read storage status",
        StorageCommand::Migrate { .. } => "Migration failed",
        StorageCommand::Compact => "Compaction failed",
        StorageCommand::DiscardRecovery { .. } => "Could not discard the recovery copy",
    };
    let result = session.with_unlocked(|vault, credentials| {
        Ok(match command {
            StorageCommand::Status => ResponsePayload::Storage(vault.storage_status()?),
            StorageCommand::Migrate { .. } => {
                if vault.uses_transaction_storage() {
                    ResponsePayload::Message("The vault already uses transaction storage.".into())
                } else {
                    vault.migrate_storage(credentials)?;
                    ResponsePayload::Message(
                        "Vault moved to transaction storage. An encrypted recovery copy of the \
                         previous file is kept until you discard it."
                            .into(),
                    )
                }
            }
            StorageCommand::Compact => {
                if !vault.uses_transaction_storage() {
                    return Err(crate::vault::VaultError::InvalidInput(
                        "Only transaction storage can be compacted; this vault is a single file."
                            .into(),
                    ));
                }
                vault.compact_storage(credentials)?;
                ResponsePayload::Message("Transaction storage compacted.".into())
            }
            StorageCommand::DiscardRecovery { .. } => ResponsePayload::Message(
                if vault.discard_storage_recovery()? {
                    "Pre-migration recovery copy deleted."
                } else {
                    "No pre-migration recovery copy is kept."
                }
                .into(),
            ),
        })
    });
    match result {
        Ok(payload) => respond_ok(payload, reply),
        Err(error) => respond_failed(context, &error, reply),
    }
}

/// Execute state work without a socket or an async response buffer.
pub(super) fn execute_command(
    state: ConnectionState,
    msg: ServerCommand,
    session: &mut crate::vault::VaultSession,
) -> outcome::CommandOutcome {
    let mut outcome = outcome::CommandOutcome::default();
    handle_command(&mut outcome.reply, state, msg, session, &mut outcome.effect);
    outcome
}
