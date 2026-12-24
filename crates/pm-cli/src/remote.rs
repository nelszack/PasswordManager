use super::output::Output;
use crate::prompt::{PromptFailure, try_prompt_for_confirmed_password};
use pm_service::{
    cli::{AttachmentCommands, BackupCommands, CliCommands, DeleteArgs, EntryArgs, TotpCommands},
    client, config,
    file::{resolve_key_path, resolve_new_key_path},
    password::generate_password as make_password,
    types::{
        self, AuditOptions, BackupRequest, CustomField, EntryUpdate, ImportRequest, PasswordEntry,
        PasswordType, SearchFilter, ServerCommand, Target, TotpCommand, UnlockInfo,
    },
    vault,
};

pub(super) fn confirmed_password(console: &Output, label: &str) -> String {
    try_prompt_for_confirmed_password(label, |message| console.print_warning(message))
        .unwrap_or_else(|failure| {
            // A rejected value is invalid input (2); a prompt that could not run is a failure (1).
            let code = match failure {
                PromptFailure::Rejected(_) => 2,
                PromptFailure::Unavailable(_) => 1,
            };
            console.exit_error(&failure.to_string(), code)
        })
}

/// A new item secret: from `file` when given, otherwise typed or pasted.
fn item_secret(console: &Output, label: &str, file: Option<&str>) -> String {
    match file {
        Some(path) => crate::prompt::secret_from_file(path)
            .unwrap_or_else(|error| console.exit_error(&error, 2)),
        None => crate::prompt::confirmed_secret(label, |message| console.print_warning(message))
            .unwrap_or_else(|error| console.exit_error(&error, 1)),
    }
}

fn hidden(console: &Output, prompt: &str, what: &str) -> String {
    crate::prompt::hidden(prompt, what).unwrap_or_else(|error| console.exit_error(&error, 1))
}

/// The mid-sentence name of an item type's main secret, for prompts.
fn secret_label(kind: types::ItemKind) -> String {
    pm_service::item_profile::profile(kind).secret_phrase()
}

pub(super) fn target_type(target: EntryArgs) -> Target {
    if let Some(id) = target.id {
        Target::Id(id)
    } else if let Some(name) = target.item {
        Target::Name(name)
    } else {
        unreachable!("clap requires a name or --id")
    }
}

fn custom_fields(
    fields: Vec<String>,
    secret_fields: Vec<String>,
) -> Result<Vec<CustomField>, String> {
    let mut parsed = Vec::new();
    for field in fields {
        let (name, value) = field
            .split_once('=')
            .ok_or_else(|| format!("custom field {field:?} must use NAME=VALUE"))?;
        let name = name.trim();
        if name.is_empty() {
            return Err("custom field names cannot be empty".to_string());
        }
        parsed.retain(|existing: &CustomField| !existing.name.eq_ignore_ascii_case(name));
        parsed.push(CustomField {
            name: name.to_string(),
            value: value.to_string().into(),
            secret: false,
        });
    }
    for name in secret_fields {
        let name = name.trim();
        if name.is_empty() {
            return Err("custom field names cannot be empty".to_string());
        }
        let value =
            crate::prompt::hidden_secret(&format!("{name}: "), &format!("custom field {name:?}"))?;
        parsed.retain(|existing| !existing.name.eq_ignore_ascii_case(name));
        parsed.push(CustomField {
            name: name.to_string(),
            value: value.into(),
            secret: true,
        });
    }
    Ok(parsed)
}

fn resolved_new_key(path: String, console: &Output) -> PasswordType {
    PasswordType::Key(
        resolve_new_key_path(&path)
            .unwrap_or_else(|error| console.exit_error(&format!("invalid key path: {error}"), 2)),
    )
}

fn resolved_key(path: String, console: &Output) -> PasswordType {
    PasswordType::Key(
        resolve_key_path(&path)
            .unwrap_or_else(|error| console.exit_error(&format!("invalid key path: {error}"), 2)),
    )
}

fn resolved_file(path: String, console: &Output) -> String {
    if path.is_empty() {
        console.exit_error("file path cannot be empty", 2);
    }
    pm_service::file::absolute_unicode_path(&path)
        .map_err(|error| format!("could not resolve file path: {error}"))
        .unwrap_or_else(|error| console.exit_error(&error, 2))
}

pub(super) async fn run(
    command: CliCommands,
    conf: &config::Config,
    client: &client::AuthenticatedClient,
    console: &Output,
) {
    match command {
        CliCommands::Duo { command } => super::duo::run(command, client, console),
        CliCommands::Totp {
            command:
                TotpCommands::Show {
                    target,
                    copy,
                    copy_time,
                    watch: true,
                },
        } => {
            let result = super::totp::watch(
                client,
                target_type(target),
                copy.then_some(copy_time.unwrap_or(conf.clipboard.timeout)),
                console,
            )
            .await;
            console.finish_watch();
            if let Err(error) = result {
                console.exit_error(&error, 1);
            }
        }
        command => {
            let copies = matches!(command, CliCommands::Get { copy: true, .. });
            if copies && conf.clipboard.timeout == 0 {
                console.exit_error(
                    "Copying is turned off (clipboard timeout 0). Turn it on with `pm config \
                     --clipboard-timeout 30`, or print the value with --password-only.",
                    2,
                );
            }
            let empty_hint = empty_list_hint(&command);
            if let CliCommands::New {
                name,
                key_path,
                locked,
            } = command
            {
                super::vaults::create(client, conf, name, key_path, locked, console);
                return;
            }
            LOOKUP.with(|slot| {
                *slot.borrow_mut() = Some(Lookup {
                    client: client.clone(),
                    session: None,
                })
            });
            let suggest_for = match &command {
                CliCommands::Get { target, .. }
                | CliCommands::History { target }
                | CliCommands::RestorePassword { target, .. } => target.item.clone(),
                CliCommands::Update { target, .. } => target.item.clone(),
                _ => None,
            };
            // How to undo a move to trash, printed after it succeeds.
            let undo = match &command {
                CliCommands::Delete(args) => args
                    .item
                    .clone()
                    .map(|name| format!("Undo with `pm restore {name:?}`."))
                    .or(args
                        .id
                        .map(|id| format!("Undo with `pm restore --id {id}`."))),
                CliCommands::Bulk(args) if args.trash => {
                    Some("`pm trash` lists the moved items; `pm restore` brings one back.".into())
                }
                _ => None,
            };
            let reveal_notes = matches!(
                command,
                CliCommands::Get {
                    reveal_secrets: true,
                    ..
                }
            );
            // A typed login password is scored by the server as it saves it.
            let weak_check = match &command {
                CliCommands::Add {
                    name,
                    kind: types::ItemKind::Login,
                    generate_password: false,
                    ..
                } => Some(name.clone()),
                _ => None,
            };
            let console = &console.revealing_notes(reveal_notes);
            let command = prepare_command(command, conf, console);
            let session = LOOKUP.with(|slot| slot.borrow_mut().take()?.session);
            match console.send_command_with_hint(client, command, empty_hint.as_deref(), session) {
                Ok(score) => {
                    if let (Some(name), Some(score)) = (weak_check, score) {
                        warn_if_weak(&name, score, console);
                    }
                }
                Err(code) => {
                    // A misspelled name: suggest close matches before exiting.
                    if code == 3
                        && let Some(name) = suggest_for
                    {
                        suggest_names(client, &name, console);
                    }
                    std::process::exit(code);
                }
            }
            // The server reports the copy's outcome as a notice (see Output).
            let _ = copies;
            if let Some(undo) = undo {
                console.print_note(&undo);
            }
        }
    }
}

/// "Did you mean" for a name that matched nothing.
fn suggest_names(client: &client::AuthenticatedClient, name: &str, console: &Output) {
    let needle = name.trim().to_lowercase();
    let short: String = needle.chars().take(3).collect();
    if short.is_empty() || console.is_json() {
        return;
    }
    let Ok(response) = client.request_response(ServerCommand::List(SearchFilter {
        query: Some(short),
        ..Default::default()
    })) else {
        return;
    };
    let pm_service::protocol::ResponsePayload::ItemPage(page) = response.payload else {
        return;
    };
    let mut names: Vec<_> = page.items.iter().map(|item| item.name.clone()).collect();
    // Same-named items appear once here; `pm list` shows each with its ID.
    names.sort_unstable();
    names.dedup();
    names.sort_by_key(|candidate| {
        let lower = candidate.to_lowercase();
        (
            !lower.starts_with(&needle) && !needle.starts_with(&lower),
            lower.len().abs_diff(needle.len()),
        )
    });
    names.truncate(3);
    if !names.is_empty() {
        console.print_note(&format!(
            "Did you mean: {}? Or search with `pm search {}`.",
            names
                .iter()
                .map(|n| format!("\"{}\"", pm_service::client::terminal_metadata(n).as_str()))
                .collect::<Vec<_>>()
                .join(", "),
            pm_service::client::terminal_metadata(name).as_str()
        ));
    }
}

/// What an empty list means for a search or filtered view, with a way forward.
fn empty_list_hint(command: &CliCommands) -> Option<String> {
    let filtered = |list: &pm_service::cli::ListArgs| {
        list.kind.is_some()
            || list.totp
            || list.no_totp
            || list.weak
            || list.stale_days.is_some()
            || !list.tags.is_empty()
            || list.favorites
    };
    match command {
        CliCommands::Search(args) => Some(match &args.query {
            Some(query) => format!(
                "No items match {:?}. Try a shorter search, or list everything with `pm view`.",
                pm_service::client::terminal_metadata(query).as_str()
            ),
            None => "No items match these filters. List everything with `pm view`.".into(),
        }),
        CliCommands::View(list) if filtered(list) => {
            Some("No items match these filters. List everything with `pm view`.".into())
        }
        _ => None,
    }
}

pub(super) fn resolve_vault(
    selected: Option<String>,
    conf: &config::Config,
    console: &Output,
) -> Option<String> {
    let vaults =
        vault::list_vaults().unwrap_or_else(|error| console.exit_error(&error.to_string(), 1));
    match selected {
        Some(wanted) => Some(
            pm_service::vault_names::Names::load()
                .resolve(&wanted, &vaults)
                .unwrap_or_else(|error| console.exit_error(&error, 2)),
        ),
        None => conf.unlock.vault_id.clone(),
    }
}

/// Fail before asking for a password when the vault to open is ambiguous.
fn require_single_vault(selected: &Option<String>, key_file: bool, console: &Output) {
    if selected.is_some() || key_file {
        return;
    }
    let vaults = vault::list_vaults().unwrap_or_default();
    if vaults.is_empty() {
        console.exit_error(
            "No vaults exist yet. Create one with `pm new --name NAME`.",
            1,
        );
    }
    if vaults.len() > 1 {
        let names = pm_service::vault_names::Names::load();
        let listed = vaults
            .iter()
            .enumerate()
            .map(|(index, id)| names.label_at(id, index, vaults.len()))
            .collect::<Vec<_>>()
            .join(", ");
        console.exit_error(
            &format!(
                "There are {} vaults ({listed}). Choose one with `pm unlock --vault NAME`, or set a \
                 default with `pm config --default-vault FILE`.",
                vaults.len()
            ),
            2,
        );
    }
}

fn prepare_command(command: CliCommands, conf: &config::Config, console: &Output) -> ServerCommand {
    match command {
        CliCommands::Operation { id } => ServerCommand::OperationStatus(id),
        CliCommands::Lock => ServerCommand::Lock(true),

        CliCommands::Unlock {
            key,
            timeout,
            vault_file,
        } => {
            let vault_file = resolve_vault(vault_file, conf, console);
            require_single_vault(&vault_file, key.is_some(), console);
            ServerCommand::Unlock(UnlockInfo {
                vault_file,
                key: if let Some(k) = key {
                    resolved_key(k, console)
                } else {
                    PasswordType::Password(hidden(console, "Master password: ", "master password"))
                },
                timeout: timeout.timeout.unwrap_or(conf.unlock.timeout),
            })
        }
        CliCommands::Status => ServerCommand::Status,
        CliCommands::Storage { command } => storage_command(command, console),
        CliCommands::SshAgent {
            command: Some(command),
        } => match command {
            pm_service::cli::SshAgentCommands::Approve { id } => {
                ServerCommand::SshDecision { id, allow: true }
            }
            pm_service::cli::SshAgentCommands::Deny { id } => {
                ServerCommand::SshDecision { id, allow: false }
            }
        },
        CliCommands::Passkey { command } => {
            use pm_service::cli::PasskeyCommands;
            let read = |prompt: &str| hidden(console, prompt, "PIN or password");
            match command {
                PasskeyCommands::Approve { id } => ServerCommand::PasskeyDecision {
                    id,
                    secret: Some(read("Master password or passkey PIN: ").into()),
                },
                PasskeyCommands::Deny { id } => ServerCommand::PasskeyDecision { id, secret: None },
                PasskeyCommands::SetPin => {
                    let pin = read("New passkey PIN: ");
                    if *zeroize::Zeroizing::new(read("Re-enter the passkey PIN: ")) != pin {
                        console.exit_error("The passkey PINs do not match.", 2);
                    }
                    ServerCommand::SetPasskeyPin(Some(pin.into()))
                }
                PasskeyCommands::RemovePin => ServerCommand::SetPasskeyPin(None),
            }
        }
        CliCommands::Kill => ServerCommand::Kill,
        CliCommands::Rekey { key_path } => ServerCommand::Rekey(if let Some(kp) = key_path {
            resolved_new_key(kp, console)
        } else {
            PasswordType::Password(confirmed_password(console, "master password"))
        }),

        CliCommands::Add {
            name,
            username,
            url,
            kind,
            notes,
            fields,
            secret_fields,
            tags,
            favorite,
            generate_password,
            secret_file,
            copy,
            no_copy,
        } => {
            if matches!(kind, types::ItemKind::Identity)
                && (generate_password || secret_file.is_some())
            {
                console.exit_error("identity items do not have a primary secret", 2);
            }
            let custom_fields = match custom_fields(fields, secret_fields) {
                Ok(fields) => fields,
                Err(error) => {
                    console.exit_error(&error, 2);
                }
            };
            let mut urls = url.into_iter();
            let primary_url = urls.next();
            let password = if matches!(kind, types::ItemKind::Identity) {
                String::new()
            } else if !generate_password {
                let typed = item_secret(console, &secret_label(kind), secret_file.as_deref());
                warn_if_duplicate(&name, console);
                typed
            } else {
                make_password(conf.genpass.length)
            };
            ServerCommand::Add {
                entry: types::TypedEntry {
                    entry: PasswordEntry {
                        name,
                        username,
                        password: password.into(),
                        url: primary_url,
                        notes: notes.map(Into::into),
                        copy: if !copy && !no_copy {
                            kind == types::ItemKind::Login && conf.copy.passwords
                        } else {
                            copy
                        },
                    },
                    kind,
                    additional_urls: urls.collect(),
                    custom_fields,
                    tags,
                    favorite,
                },
                copy_timeout: conf.clipboard.timeout,
                check_strength: kind == types::ItemKind::Login && !generate_password,
            }
        }

        CliCommands::Delete(DeleteArgs { item, id }) => match (id, item) {
            (Some(i), None) => ServerCommand::Delete(Target::Id(i)),
            (None, Some(n)) => ServerCommand::Delete(Target::Name(n)),
            _ => unreachable!("clap requires exactly one delete target"),
        },
        CliCommands::Bulk(args) => bulk_command(args, console),
        CliCommands::Vaults {
            command:
                Some(pm_service::cli::VaultsCommand::Delete {
                    vault,
                    key,
                    keep_key,
                    yes,
                }),
            ..
        } => delete_vault(vault, key, keep_key, yes, conf, console),
        CliCommands::View(options) => ServerCommand::List(SearchFilter {
            list: options.into(),
            ..Default::default()
        }),
        CliCommands::Search(args) => ServerCommand::List(SearchFilter {
            query: args.query,
            name: args.name,
            username: args.username,
            url: args.url,
            notes: args.notes.map(Into::into),
            list: args.list.into(),
        }),
        CliCommands::History { target } => ServerCommand::History(target_type(target)),
        CliCommands::Attachment { command } => ServerCommand::Attachment(match command {
            AttachmentCommands::Add { target, path, name } => types::AttachmentCommand::Add {
                target: target_type(target),
                path: resolved_file(path, console),
                name,
            },
            AttachmentCommands::Save {
                target,
                name,
                path,
                force,
            } => types::AttachmentCommand::Save {
                target: target_type(target),
                name,
                path: resolved_file(path, console),
                force,
            },
            AttachmentCommands::Remove { target, name } => types::AttachmentCommand::Remove {
                target: target_type(target),
                name,
            },
        }),
        CliCommands::RestorePassword { target, revision } => ServerCommand::RestorePassword {
            target: target_type(target),
            revision,
        },
        CliCommands::Trash => ServerCommand::Trash,
        CliCommands::Restore { id, item } => ServerCommand::RestoreTrash(match (id, item) {
            (Some(id), _) => id,
            (None, Some(name)) => trashed_id(&name, console),
            (None, None) => unreachable!("clap requires a name or --id"),
        }),
        CliCommands::Purge(args) => {
            let prompt = args.id.map_or_else(
                || "Permanently erase all trashed items?".into(),
                |id| format!("Permanently erase trashed item {id}?"),
            );
            confirm_permanent(args.yes, &prompt, console);
            ServerCommand::PurgeTrash(args.id)
        }

        CliCommands::Audit {
            stale_days,
            breaches,
            require_totp,
        } => ServerCommand::Audit(AuditOptions {
            stale_days,
            check_breaches: breaches,
            require_totp,
        }),
        CliCommands::Totp { command } => match command {
            TotpCommands::Set { target } => ServerCommand::Totp(TotpCommand::Set {
                target: target_type(target),
                configuration: hidden(
                    console,
                    "Setup key (Base32) or otpauth:// link from the site: ",
                    "authenticator setup key",
                )
                .into(),
            }),
            TotpCommands::Duo { target, mode } => ServerCommand::Totp(TotpCommand::Duo {
                target: target_type(target),
                activation: hidden(
                    console,
                    "Duo activation link (HTTPS or duo://): ",
                    "Duo activation link",
                )
                .into(),
                mode,
            }),
            TotpCommands::Show {
                target,
                copy,
                copy_time,
                watch: _,
            } => ServerCommand::Totp(TotpCommand::Show {
                target: target_type(target),
                copy_timeout: copy.then_some(copy_time.unwrap_or(conf.clipboard.timeout)),
            }),
            TotpCommands::Remove { target } => ServerCommand::Totp(TotpCommand::Remove {
                target: target_type(target),
            }),
        },
        CliCommands::Backup { command } => match command {
            BackupCommands::Create {
                path,
                key_path,
                force,
            } => ServerCommand::Backup(BackupRequest {
                path: resolved_file(path, console),
                key_pass: key_path.map_or_else(
                    || PasswordType::Password(confirmed_password(console, "backup password")),
                    |path| resolved_key(path, console),
                ),
                force,
            }),
            BackupCommands::Restore { path, key_path } => {
                let key_pass = key_path.map_or_else(
                    || {
                        PasswordType::Password(hidden(
                            console,
                            "Backup password: ",
                            "backup password",
                        ))
                    },
                    |path| resolved_key(path, console),
                );
                ServerCommand::RestoreBackup(BackupRequest {
                    path: resolved_file(path, console),
                    key_pass,
                    force: false,
                })
            }
        },

        CliCommands::Update {
            add,
            target,
            metadata,
        } => {
            let password = if add.generate_password {
                Some(make_password(conf.genpass.length))
            } else if add.password || add.secret_file.is_some() {
                let label = metadata
                    .kind
                    .map_or_else(|| "password".to_owned(), secret_label);
                Some(item_secret(console, &label, add.secret_file.as_deref()))
            } else {
                None
            };
            let set_fields = match custom_fields(metadata.fields, metadata.secret_fields) {
                Ok(fields) => fields,
                Err(error) => {
                    console.exit_error(&error, 2);
                }
            };
            ServerCommand::Update(types::TypedUpdate {
                entry: EntryUpdate {
                    target: target_type(target),
                    password: password.map(Into::into),
                    update: add.into(),
                },
                kind: metadata.kind,
                add_url: metadata.add_url,
                remove_url: metadata.remove_url,
                clear_urls: metadata.clear_urls,
                set_fields,
                remove_fields: metadata.remove_fields,
                clear_fields: metadata.clear_fields,
                add_tags: metadata.add_tags,
                remove_tags: metadata.remove_tags,
                clear_tags: metadata.clear_tags,
                favorite: if metadata.favorite {
                    Some(true)
                } else if metadata.unfavorite {
                    Some(false)
                } else {
                    None
                },
            })
        }

        CliCommands::Get {
            target,
            password_only,
            reveal_secrets,
            field,
            copy,
        } => {
            if let Some(name) = field {
                ServerCommand::GetField {
                    target: target_type(target),
                    name,
                    copy_timeout: copy.then_some(conf.clipboard.timeout),
                }
            } else if password_only {
                ServerCommand::GetSecret(target_type(target))
            } else {
                ServerCommand::Get {
                    target: target_type(target),
                    // Zero asks the server for details without touching the clipboard.
                    copy_timeout: if copy { conf.clipboard.timeout } else { 0 },
                    reveal_secrets,
                }
            }
        }
        CliCommands::Export {
            path,
            format,
            force,
            yes,
        } => {
            // The same file-name rule as the desktop picker and the vault itself.
            if let Err(error) = pm_service::types::ExportFormat::of_path(&path, format) {
                console.exit_error(&error, 2);
            }
            let path = resolved_file(path, console);
            confirm_export(yes, &path, console);
            ServerCommand::Export { path, force }
        }

        CliCommands::Import {
            path,
            new,
            key_path,
            preview,
            conflicts,
        } => {
            if !new && key_path.is_some() {
                console.exit_error("--key can only be used together with --new", 2);
            }
            let keypass = if preview || !new {
                None
            } else {
                Some(match key_path {
                    Some(path) => resolved_new_key(path, console),
                    None => PasswordType::Password(confirmed_password(console, "master password")),
                })
            };
            ServerCommand::Import(ImportRequest {
                path: resolved_file(path, console),
                new,
                key_pass: keypass,
                preview,
                conflicts,
                password_history_limit: conf.recovery.password_history_limit,
                // The CLI imports the file as found; `--preview` only reports.
                review: None,
            })
        }
        _ => unreachable!("local commands are handled before remote dispatch"),
    }
}

/// `pm bulk`: the chosen items and the revision they were read at, so a
/// change made in between is refused instead of applied to other items.
fn bulk_command(args: pm_service::cli::BulkArgs, console: &Output) -> ServerCommand {
    let response = look_up(ServerCommand::List(SearchFilter::default()))
        .unwrap_or_else(|error| console.exit_error(&error, 1));
    let pm_service::protocol::ResponsePayload::ItemPage(page) = response.payload else {
        console.exit_error(&response.error_message(), 1)
    };
    let names: Vec<_> = page
        .items
        .iter()
        .map(|item| (item.id, item.name.as_str()))
        .collect();
    let ids = bulk_ids(&names, &args.items, &args.ids)
        .unwrap_or_else(|(error, code)| console.exit_error(&error, code));
    ServerCommand::Bulk {
        ids,
        base_revision: page.revision,
        action: if args.trash {
            types::BulkAction::Trash
        } else if args.favorite || args.unfavorite {
            types::BulkAction::Favorite {
                favorite: args.favorite,
            }
        } else {
            types::BulkAction::AddTags {
                tags: args.add_tags,
            }
        },
    }
}

/// The distinct IDs of the items chosen by name or ID, or the error and exit
/// code. Names follow the rule for one item: exact, else a single match
/// ignoring case.
fn bulk_ids(
    items: &[(usize, &str)],
    names: &[String],
    ids: &[usize],
) -> Result<Vec<usize>, (String, i32)> {
    let mut chosen = Vec::with_capacity(names.len() + ids.len());
    for &id in ids {
        if !items.iter().any(|(known, _)| *known == id) {
            return Err((format!("No item has the ID {id}. See `pm list`."), 3));
        }
        chosen.push(id);
    }
    for name in names {
        let matching = |same: &dyn Fn(&str) -> bool| -> Vec<usize> {
            items
                .iter()
                .filter(|(_, candidate)| same(candidate))
                .map(|(id, _)| *id)
                .collect()
        };
        let mut found = matching(&|candidate| candidate == name);
        if found.is_empty() {
            found = matching(&|candidate| candidate.eq_ignore_ascii_case(name));
        }
        match found[..] {
            [id] => chosen.push(id),
            [] => return Err((format!("No item is named {name:?}. See `pm list`."), 3)),
            _ => {
                let ids: Vec<_> = found.iter().map(ToString::to_string).collect();
                return Err((
                    format!(
                        "Several items are named {name:?} (IDs {}). Choose with --id.",
                        ids.join(", ")
                    ),
                    2,
                ));
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    chosen.retain(|id| seen.insert(*id));
    Ok(chosen)
}

/// The trash ID for a name, resolved the same way as item names elsewhere.
fn trashed_id(name: &str, console: &Output) -> usize {
    let response =
        look_up(ServerCommand::Trash).unwrap_or_else(|error| console.exit_error(&error, 1));
    let pm_service::protocol::ResponsePayload::Trash(page) = response.payload else {
        console.exit_error(&response.error_message(), 1)
    };
    let exact: Vec<_> = page.trash.iter().filter(|item| item.name == name).collect();
    let loose: Vec<_> = page
        .trash
        .iter()
        .filter(|item| item.name.eq_ignore_ascii_case(name))
        .collect();
    match (exact.as_slice(), loose.as_slice()) {
        ([one], _) | ([], [one]) => one.id,
        ([], []) => console.exit_error(
            &format!("No trashed item is named {name:?}. See `pm trash`."),
            3,
        ),
        _ => console.exit_error(
            &format!(
                "Several trashed items are named {name:?} (IDs {}). Choose one with --id.",
                loose
                    .iter()
                    .map(|item| item.id.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            2,
        ),
    }
}

/// Lookups made while preparing a command, before it is sent.
struct Lookup {
    client: client::AuthenticatedClient,
    /// The unlock the IDs in the command were read from. IDs mean other items
    /// in another vault, so the command is sent for this session only.
    session: Option<String>,
}

thread_local! {
    static LOOKUP: std::cell::RefCell<Option<Lookup>> = const { std::cell::RefCell::new(None) };
}

/// Read what the command being prepared needs to name its items by ID, and
/// keep that command to the unlock session that answered.
fn look_up(command: ServerCommand) -> Result<pm_service::protocol::ProtocolResponse, String> {
    LOOKUP.with(|slot| {
        let mut slot = slot.borrow_mut();
        let lookup = slot.as_mut().ok_or("could not read the vault")?;
        let response = super::send_command(&lookup.client, command)?;
        if response.code == 0 {
            let session = response.session_id.clone();
            lookup.session = Some(session.ok_or("server response is missing an unlock session")?);
        }
        Ok(response)
    })
}

/// Two items with one name make every later `pm get NAME` ambiguous; say so.
fn warn_if_duplicate(name: &str, console: &Output) {
    let client = LOOKUP.with(|slot| slot.borrow().as_ref().map(|lookup| lookup.client.clone()));
    let Some(client) = client else { return };
    let Ok(response) = client.request_response(ServerCommand::List(SearchFilter {
        name: Some(name.to_owned()),
        ..Default::default()
    })) else {
        return;
    };
    if let pm_service::protocol::ResponsePayload::ItemPage(page) = response.payload
        && let Some(existing) = page
            .items
            .iter()
            .find(|item| item.name.eq_ignore_ascii_case(name.trim()))
    {
        console.print_warning(&format!(
            "an item named {:?} already exists (#{}). Both are kept; refer to them by --id, or \
             rename one with `pm update --id ID --name NEW`.",
            existing.name, existing.id
        ));
    }
}

/// Warn about a weak new login password, from the score the server computed
/// as it saved it (so the CLI never builds the zxcvbn dictionaries).
fn warn_if_weak(name: &str, score: u8, console: &Output) {
    let Some((score, rating)) = pm_service::password::score_rating(score) else {
        return;
    };
    if score <= 1 {
        console.print_warning(&format!(
            "this password is weak ({rating}, {score}/4). Replace it with `pm update {:?} --generate`.",
            name
        ));
    }
}

/// A plaintext export holds every secret; ask first, as the desktop app does.
fn confirm_export(yes: bool, path: &str, console: &Output) {
    use std::io::{self, Write};
    if yes {
        return;
    }
    if !console.can_prompt() || crate::prompt::from_stdin() {
        console.exit_error(
            "A plaintext export contains every password. Rerun with --yes to confirm.",
            2,
        );
    }
    eprint!(
        "This writes every password in plain text to {}. Type export to continue: ",
        pm_service::client::terminal_metadata(path).as_str()
    );
    let _ = io::stderr().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() || answer.trim() != "export" {
        console.exit_error("Export canceled; nothing was written.", 2);
    }
}

/// Permanent whole-vault deletion (`pm vaults delete`).
fn delete_vault(
    vault_file: Option<String>,
    key: Option<String>,
    keep_key: bool,
    yes: bool,
    conf: &config::Config,
    console: &Output,
) -> ServerCommand {
    let vault_file = resolve_vault(vault_file, conf, console);
    require_single_vault(&vault_file, false, console);
    let label = vault_file.as_deref().map_or_else(
        || "this vault".to_owned(),
        |id| {
            let vaults = vault::list_vaults().unwrap_or_default();
            format!(
                "the vault \"{}\"",
                pm_service::vault_names::Names::load().label(id, &vaults)
            )
        },
    );
    confirm_permanent(
        yes,
        &format!("Permanently delete {label} and every item in it?"),
        console,
    );
    ServerCommand::Delete(Target::Vault {
        key: if let Some(k) = key {
            resolved_key(k, console)
        } else {
            PasswordType::Password(hidden(
                console,
                "Master password of the vault to delete: ",
                "master password",
            ))
        },
        keep_key,
        vault_file,
    })
}

/// `pm storage`. Migration and discarding the recovery copy cannot be undone:
/// both explain the change, ask for `yes`, and re-verify the vault's own
/// master password or key file (checked by the service, never stored).
fn storage_command(command: pm_service::cli::StorageCommands, console: &Output) -> ServerCommand {
    use pm_service::{cli::StorageCommands, types::StorageCommand};
    let key = |key: Option<String>| match key {
        Some(path) => resolved_key(path, console),
        None => PasswordType::Password(hidden(
            console,
            "Master password of the unlocked vault: ",
            "master password",
        )),
    };
    ServerCommand::Storage(match command {
        StorageCommands::Status => StorageCommand::Status,
        StorageCommands::Compact => StorageCommand::Compact,
        StorageCommands::RotateKey { key: path, yes } => {
            confirm_irreversible(
                yes,
                "Rotate this vault's hidden data key? Your master password or key file stays the \
                 same. Everything stored on this device is rewritten under a new data key and the \
                 next sync uploads a full copy. Sync your other devices first: they must download \
                 the vault again, and changes only they have cannot be merged afterwards. Backups \
                 and older server copies keep the old data key.",
                "Rotation canceled; nothing was changed.",
                console,
            );
            StorageCommand::RotateKey { key: key(path) }
        }
    })
}

fn confirm_irreversible(yes: bool, prompt: &str, canceled: &str, console: &Output) {
    use std::io::{self, Write};
    if yes {
        return;
    }
    if !console.can_prompt() || crate::prompt::from_stdin() {
        console.exit_error(
            "This change cannot be undone and requires confirmation. Rerun with --yes to confirm.",
            2,
        );
    }
    eprint!("{prompt} This cannot be undone. Type yes to continue: ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() || answer.trim() != "yes" {
        console.exit_error(canceled, 2);
    }
}

pub(super) fn confirm_permanent(yes: bool, prompt: &str, console: &Output) {
    use std::io::{self, Write};
    if yes {
        return;
    }
    if !console.can_prompt() || crate::prompt::from_stdin() {
        console.exit_error(
            "Permanent deletion requires confirmation. Rerun with --yes to confirm.",
            2,
        );
    }
    eprint!("{prompt} This cannot be undone. Type yes to continue: ");
    let _ = io::stderr().flush();
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).is_err() || answer.trim() != "yes" {
        console.exit_error("Deletion canceled; nothing was deleted.", 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use pm_service::cli::Cli;

    #[test]
    fn generated_update_becomes_a_domain_secret_before_transport() {
        let cli = Cli::try_parse_from([
            "pm",
            "update",
            "--id",
            "3",
            "--name",
            "Renamed",
            "--password",
            "--generate-password",
        ])
        .unwrap();
        let conf = config::Config::default();
        let command = prepare_command(cli.command.unwrap(), &conf, &Output::default());
        let ServerCommand::Update(update) = &command else {
            panic!("expected typed update");
        };
        assert_eq!(update.entry.update.name.as_deref(), Some("Renamed"));
        let secret = update.entry.password.as_deref().unwrap();
        assert_eq!(secret.len(), conf.genpass.length as usize);
        assert!(!format!("{command:?}").contains(secret));
        let wire = serde_json::to_value(&update.entry).unwrap();
        assert_eq!(wire["password"].as_str(), Some(secret.as_str()));
        assert!(wire["update"].get("generate_password").is_none());
    }

    #[test]
    fn bulk_targets_resolve_like_single_items_and_appear_once() {
        let items = [
            (1, "GitHub"),
            (2, "github"),
            (3, "Mail"),
            (4, "Twin"),
            (5, "Twin"),
        ];
        let names = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        let ids = |wanted: &[&str], ids: &[usize]| bulk_ids(&items, &names(wanted), ids);
        assert_eq!(ids(&["github", "mail"], &[3]).unwrap(), [3, 2]);
        assert_eq!(ids(&[], &[5, 4, 5]).unwrap(), [5, 4]);
        assert_eq!(ids(&["missing"], &[]).unwrap_err().1, 3);
        assert_eq!(ids(&["mail"], &[9]).unwrap_err().1, 3);
        let (error, code) = ids(&["Twin"], &[]).unwrap_err();
        assert!(code == 2 && error.contains("4, 5"), "{error}");
        // No exact match and two that differ only in case.
        assert_eq!(ids(&["GITHUB"], &[]).unwrap_err().1, 2);
    }

    /// IDs read from one vault never act on another one opened meanwhile: the
    /// service refuses a request whose expected session is no longer open.
    #[cfg(unix)]
    #[tokio::test]
    async fn commands_naming_items_are_kept_to_the_unlock_they_were_read_from() {
        use crate::session::fake;
        use pm_service::protocol::{ResponseCode, ResponsePayload, RpcResponse};

        let session = "ab".repeat(32);
        let page = serde_json::json!({"revision": 7, "total": 1, "items": [{
            "id": 4, "revision": 1, "name": "Mail", "username": null, "kind": "login",
            "urls": [], "has_totp": false, "has_duo": false,
        }]});
        let trash = serde_json::json!({"trash": [{
            "id": 4, "name": "Mail", "kind": "login", "username": null,
            "deleted": "", "has_totp": false,
        }]});
        for (arguments, lookup) in [
            (
                &["pm", "bulk", "Mail", "--trash"][..],
                ResponsePayload::ItemPage(serde_json::from_value(page).unwrap()),
            ),
            (
                &["pm", "restore", "Mail"],
                ResponsePayload::Trash(serde_json::from_value(trash).unwrap()),
            ),
        ] {
            let (_root, listener, client) = fake::service();
            let opened = session.clone();
            let service = std::thread::spawn(move || {
                fake::answer(&listener, |envelope| {
                    assert_eq!(envelope.expected_session, None);
                    let mut response = RpcResponse::new(ResponseCode::Success, lookup);
                    response.session_id = Some(opened.clone());
                    response
                });
                fake::answer(&listener, |envelope| {
                    assert_eq!(envelope.expected_session.as_ref(), Some(&opened));
                    assert!(
                        matches!(
                            &envelope.command,
                            ServerCommand::Bulk { ids, base_revision: 7, .. } if ids[..] == [4]
                        ) || matches!(envelope.command, ServerCommand::RestoreTrash(4))
                    );
                    RpcResponse::message(ResponseCode::Success, "done")
                });
            });
            let command = Cli::try_parse_from(arguments).unwrap().command.unwrap();
            run(
                command,
                &config::Config::default(),
                &client,
                &Output::default(),
            )
            .await;
            service.join().unwrap();
        }
    }

    #[test]
    fn field_copy_preserves_the_configured_timeout() {
        let cli = Cli::try_parse_from(["pm", "get", "--id", "3", "--field", "recovery", "--copy"])
            .unwrap();
        let mut conf = config::Config::default();
        conf.clipboard.timeout = 42;
        assert!(matches!(
            prepare_command(cli.command.unwrap(), &conf, &Output::default()),
            ServerCommand::GetField {
                target: Target::Id(3),
                copy_timeout: Some(42),
                ..
            }
        ));
    }
}
