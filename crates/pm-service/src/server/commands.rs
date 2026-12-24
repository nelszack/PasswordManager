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

/// Records the outcome of a credential-checked attempt. A refusal because
/// the key-derivation budget is saturated ([`VaultError::Busy`]) checked no
/// credential, so it is neither a success nor a failed attempt.
fn record_outcome<T>(state: &ConnectionState, outcome: &Result<T, crate::vault::VaultError>) {
    if !matches!(outcome, Err(crate::vault::VaultError::Busy)) {
        record_attempt(state, outcome.is_ok());
    }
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
            record_outcome(&state, &result);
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
            let confirmed = match session.confirms_person(&crate::file::data_dir(), secret.expose())
            {
                Ok(confirmed) => confirmed,
                Err(error) => {
                    // Nothing was checked: the request keeps waiting.
                    respond_domain_error(&error, reply);
                    return;
                }
            };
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
                        vault.zeroize();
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
                    let opened = created
                        .ok_or(crate::vault::VaultError::Locked)
                        .and_then(|vault| install_unlocked(&state, session, vault, credentials));
                    if opened.is_ok() {
                        state.inactivity_timeout.store(timeout, Ordering::Release);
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
            let deleted = delete_vault(key, keep_key, vault_file.as_deref());
            record_outcome(&state, &deleted);
            match deleted {
                Ok(()) => respond("Vault deleted.", reply),
                Err(error) => respond_domain_error(&error, reply),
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
/// Local storage maintenance (docs/storage-log.md). Rotating the data key
/// cannot be undone for older copies, so it first re-verifies the person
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
    if let StorageCommand::RotateKey { key } = &mut command {
        if throttled(state, reply) {
            key.zeroize();
            return;
        }
        let confirmed = match session.confirms_credentials(key) {
            Ok(confirmed) => confirmed,
            Err(error) => {
                key.zeroize();
                respond_domain_error(&error, reply);
                return;
            }
        };
        record_attempt(state, confirmed);
        if !confirmed {
            key.zeroize();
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
        StorageCommand::Compact => "Compaction failed",
        StorageCommand::RotateKey { .. } => "Data key rotation failed",
    };
    let result = session.with_unlocked(|vault, credentials| {
        Ok(match &mut command {
            StorageCommand::Status => ResponsePayload::Storage(vault.storage_status()?),
            StorageCommand::Compact => {
                vault.compact_storage(credentials)?;
                ResponsePayload::Message("Transaction storage compacted.".into())
            }
            StorageCommand::RotateKey { key } => {
                let rotated = vault.rotate_data_key(credentials, key);
                key.zeroize();
                rotated?;
                ResponsePayload::Message(
                    "Data key rotated; every stored object was rewritten under the new key. \
                     Backups keep the old key. Synced devices must download the vault again \
                     (`pm sync pull --copy`)."
                        .into(),
                )
            }
        })
    });
    command.zeroize();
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
