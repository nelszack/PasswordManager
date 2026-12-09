use super::*;
use clap::{Command, CommandFactory, Parser};

fn assert_complete_help(command: &Command, path: &str) {
    for argument in command.get_arguments() {
        let id = argument.get_id().as_str();
        if !matches!(id, "help" | "version") && argument.get_help().is_none() {
            panic!("{path}: argument `{id}` has no help text");
        }
    }

    for subcommand in command.get_subcommands() {
        if subcommand.is_hide_set() {
            continue;
        }
        let subcommand_path = format!("{path} {}", subcommand.get_name());
        assert!(
            subcommand.get_about().is_some(),
            "{subcommand_path}: command has no description"
        );
        assert_complete_help(subcommand, &subcommand_path);
    }
}

#[test]
fn every_visible_command_and_argument_has_help_text() {
    assert_complete_help(&Cli::command(), "pm");
}

#[test]
fn root_help_groups_list_every_visible_command_exactly_once() {
    let mut grouped: Vec<&str> = COMMAND_GROUPS
        .iter()
        .flat_map(|(_, names)| names.iter().copied())
        .collect();
    let mut visible: Vec<String> = Cli::command()
        .get_subcommands()
        .filter(|command| !command.is_hide_set())
        .map(|command| command.get_name().to_owned())
        .chain(["help".to_owned()])
        .collect();
    grouped.sort_unstable();
    visible.sort_unstable();
    assert_eq!(grouped, visible);
}

#[test]
fn delete_usage_names_one_target_and_update_generate_implies_password() {
    let mut command = Cli::command();
    let usage = command
        .find_subcommand_mut("delete")
        .unwrap()
        .render_usage()
        .to_string();
    assert!(usage.contains("<NAME|--id <ID>>"), "{usage}");
    assert!(Cli::try_parse_from(["pm", "update", "github", "--generate"]).is_ok());
    let cli = Cli::try_parse_from(["pm", "--password-stdin", "unlock", "--vault", "Work"]).unwrap();
    assert!(cli.password_stdin);
    assert!(matches!(
        cli.command,
        Some(CliCommands::Unlock { vault_file: Some(ref name), .. }) if name == "Work"
    ));
}

#[test]
fn global_port_override_parses_and_rejects_zero() {
    let cli = Cli::try_parse_from(["pm", "--port", "8787", "status"]).unwrap();
    assert_eq!(cli.port, Some(8787));
    assert!(Cli::try_parse_from(["pm", "status", "--port", "0"]).is_err());
}

#[test]
fn test_get_selectors_parse_and_reject_vault_targets() {
    for (args, expected_id, expected_name) in [
        (vec!["pm", "get", "foo"], None, Some("foo")),
        (vec!["pm", "get", "--id", "3"], Some(3), None),
    ] {
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(CliCommands::Get { target, .. }) = cli.command else {
            panic!("expected Get command");
        };
        assert_eq!(target.id, expected_id);
        assert_eq!(target.item.as_deref(), expected_name);
    }
    assert!(Cli::try_parse_from(["pm", "get", "--vault", "--key", "k.bin"]).is_err());
}

#[test]
fn test_delete_by_name_parses_and_requires_a_target() {
    let cli = Cli::try_parse_from(["pm", "delete", "foo"]).unwrap();
    match cli.command {
        Some(CliCommands::Delete(target)) => {
            assert_eq!(target.id, None);
            assert_eq!(target.item.as_deref(), Some("foo"));
        }
        _ => panic!("expected Delete command"),
    }
    assert!(Cli::try_parse_from(["pm", "delete"]).is_err());
}

#[test]
fn test_delete_vault_keep_key_requires_a_key_file() {
    let cli = Cli::try_parse_from([
        "pm",
        "vaults",
        "delete",
        "--key",
        "./shared.key",
        "--keep-key",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Some(CliCommands::Vaults {
            command: Some(VaultsCommand::Delete { keep_key: true, .. }),
            ..
        })
    ));
    assert!(Cli::try_parse_from(["pm", "vaults", "delete", "--keep-key"]).is_err());
}

#[test]
fn storage_commands_parse_and_migration_keys_are_optional() {
    use crate::cli::StorageCommands;
    for (args, expected) in [
        (vec!["pm", "storage", "status"], "status"),
        (vec!["pm", "storage", "compact"], "compact"),
        (vec!["pm", "storage", "migrate", "--yes"], "migrate"),
        (
            vec!["pm", "storage", "discard-recovery", "--key", "a.key"],
            "discard",
        ),
    ] {
        let Some(CliCommands::Storage { command }) = Cli::try_parse_from(args).unwrap().command
        else {
            panic!("expected a storage command");
        };
        let name = match command {
            StorageCommands::Status => "status",
            StorageCommands::Compact => "compact",
            StorageCommands::Migrate {
                key: None,
                yes: true,
            } => "migrate",
            StorageCommands::DiscardRecovery {
                key: Some(_),
                yes: false,
            } => "discard",
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(name, expected);
    }
    assert!(Cli::try_parse_from(["pm", "storage"]).is_err());
    assert!(Cli::try_parse_from(["pm", "storage", "compact", "--yes"]).is_err());
    let cli = Cli::try_parse_from(["pm", "config", "--new-vault-storage", "transaction"]).unwrap();
    let Some(CliCommands::Config(args)) = cli.command else {
        panic!("expected config");
    };
    assert_eq!(
        args.new_vault_storage,
        Some(crate::types::StorageFormat::Transaction)
    );
}

#[test]
fn obsolete_cli_selectors_are_rejected() {
    for args in [
        vec!["pm", "delete", "--vault"],
        vec!["pm", "delete", "--entry-name", "foo"],
        vec!["pm", "get", "--entry-name", "foo"],
    ] {
        assert!(Cli::try_parse_from(args).is_err());
    }
}

#[test]
fn test_genpass_parses_and_rejects_invalid_option_combinations() {
    let cli = Cli::try_parse_from(["pm", "genpass", "--length", "20", "--copy"]).unwrap();
    match cli.command {
        Some(CliCommands::Genpass {
            length,
            copy,
            no_copy,
            ..
        }) => {
            assert_eq!(length, Some(20));
            assert!(copy);
            assert!(!no_copy);
        }
        _ => panic!("expected Genpass command"),
    }
    assert!(Cli::try_parse_from(["pm", "genpass", "--length", "0"]).is_err());
    assert!(Cli::try_parse_from(["pm", "genpass", "--passphrase", "--words", "0"]).is_err());
    assert!(Cli::try_parse_from(["pm", "genpass", "--no-symbols", "--symbols", "abc"]).is_err());
    assert!(Cli::try_parse_from(["pm", "genpass", "--passphrase", "--no-uppercase"]).is_err());
}

#[test]
fn config_reset_is_exclusive_and_noop_is_detectable() {
    assert!(!ConfigArgs::default().has_updates());
    assert!(Cli::try_parse_from(["pm", "config", "--reset"]).is_ok());
    assert!(Cli::try_parse_from(["pm", "config", "--reset", "--length", "24"]).is_err());
    let cli = Cli::try_parse_from(["pm", "config", "--sync-automatic", "false"]).unwrap();
    let Some(CliCommands::Config(args)) = cli.command else {
        panic!("expected Config command")
    };
    assert!(args.has_updates());
    assert_eq!(
        crate::config::ConfigChanges::from(args).sync_automatic,
        Some(false)
    );
}

#[test]
fn passcheck_can_prompt_and_command_aliases_parse() {
    assert!(Cli::try_parse_from(["pm", "passcheck"]).is_ok());
    assert!(matches!(
        Cli::try_parse_from(["pm", "list"]).unwrap().command,
        Some(CliCommands::View(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["pm", "init"]).unwrap().command,
        Some(CliCommands::New { .. })
    ));
}

#[test]
fn test_completions_parses() {
    let cli = Cli::try_parse_from(["pm", "completions", "bash"]).unwrap();
    match cli.command {
        Some(CliCommands::Completions { shell, output }) => {
            assert!(matches!(shell, Shell::Bash));
            assert_eq!(output.to_string_lossy(), "-");
        }
        _ => panic!("expected Completions command"),
    }
}

#[test]
fn test_native_host_install_parses() {
    let cli = Cli::try_parse_from([
        "pm",
        "native-host",
        "install",
        "--extension-id",
        "abcdefghijklmnopabcdefghijklmnop",
        "--browser",
        "chromium",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Some(CliCommands::NativeHost {
            command: NativeHostCommands::Install {
                browser: NativeBrowser::Chromium,
                ..
            }
        })
    ));
}

#[test]
fn test_encrypted_backup_commands_parse() {
    let create = Cli::try_parse_from([
        "pm",
        "backup",
        "create",
        "--path",
        "vault.pmbackup",
        "--force",
    ])
    .unwrap();
    assert!(matches!(
        create.command,
        Some(CliCommands::Backup {
            command: BackupCommands::Create { force: true, .. }
        })
    ));

    let restore = Cli::try_parse_from([
        "pm",
        "backup",
        "restore",
        "--path",
        "vault.pmbackup",
        "--key",
        "backup.key",
    ])
    .unwrap();
    assert!(matches!(
        restore.command,
        Some(CliCommands::Backup {
            command: BackupCommands::Restore {
                key_path: Some(_),
                ..
            }
        })
    ));
}

#[test]
fn test_human_duration_parses() {
    assert_eq!(parse_duration("90").unwrap(), 90);
    assert_eq!(parse_duration("15m").unwrap(), 900);
    assert_eq!(parse_duration("2h").unwrap(), 7200);
    assert_eq!(parse_duration("1d").unwrap(), 86400);
    assert!(parse_duration("later").is_err());
}

#[test]
fn test_search_query_and_filters_parse() {
    let cli = Cli::try_parse_from(["pm", "search", "github", "--username", "alice"]).unwrap();
    match cli.command {
        Some(CliCommands::Search(args)) => {
            assert_eq!(args.query.as_deref(), Some("github"));
            assert_eq!(args.username.as_deref(), Some("alice"));
        }
        _ => panic!("expected Search command"),
    }
    assert!(Cli::try_parse_from(["pm", "search"]).is_err());
    assert!(Cli::try_parse_from(["pm", "search", "--stale-days", "90"]).is_ok());
    assert!(Cli::try_parse_from(["pm", "search", "--tag", "work"]).is_ok());
    assert!(Cli::try_parse_from(["pm", "search", "--favorites"]).is_ok());
}

#[test]
fn security_health_options_parse() {
    let cli = Cli::try_parse_from([
        "pm",
        "audit",
        "--stale-days",
        "365",
        "--breaches",
        "--require-totp",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Some(CliCommands::Audit {
            stale_days: Some(365),
            breaches: true,
            require_totp: true,
        })
    ));
}

#[test]
fn typed_items_multiple_urls_and_list_options_parse() {
    let add = Cli::try_parse_from([
        "pm",
        "add",
        "--name",
        "Office Wi-Fi",
        "--type",
        "wifi",
        "--url",
        "https://router.example",
        "--url",
        "https://backup-router.example",
    ])
    .unwrap();
    assert!(matches!(
        add.command,
        Some(CliCommands::Add {
            kind: ItemKind::Wifi,
            url,
            ..
        }) if url.len() == 2
    ));

    let view = Cli::try_parse_from([
        "pm",
        "view",
        "--type",
        "payment-card",
        "--sort",
        "modified",
        "--descending",
    ])
    .unwrap();
    assert!(matches!(
        view.command,
        Some(CliCommands::View(ListArgs {
            kind: Some(ItemKind::PaymentCard),
            sort: SortField::Modified,
            descending: true,
            ..
        }))
    ));

    assert!(Cli::try_parse_from(["pm", "search", "--type", "secure-note"]).is_ok());
    assert!(
        Cli::try_parse_from(["pm", "update", "--id", "1", "--url", "a", "--clear-urls"]).is_err()
    );

    let import = Cli::try_parse_from([
        "pm",
        "import",
        "--path",
        "vault.csv",
        "--preview",
        "--conflicts",
        "replace",
    ])
    .unwrap();
    assert!(matches!(
        import.command,
        Some(CliCommands::Import {
            preview: true,
            conflicts: crate::types::ConflictPolicy::Replace,
            ..
        })
    ));
    assert!(
        Cli::try_parse_from(["pm", "import", "--path", "vault.csv", "--key", "key.bin"]).is_err()
    );

    let export = Cli::try_parse_from(["pm", "export", "--path", "vault.json", "--force"]).unwrap();
    assert!(matches!(
        export.command,
        Some(CliCommands::Export { path, force, .. }) if path == "vault.json" && force
    ));

    assert!(
        Cli::try_parse_from([
            "pm",
            "update",
            "--id",
            "1",
            "--field",
            "environment=production",
            "--secret-field",
            "token",
        ])
        .is_ok()
    );
}

#[test]
fn test_totp_commands_parse() {
    let set = Cli::try_parse_from(["pm", "totp", "set", "--id", "7"]).unwrap();
    assert!(matches!(
        set.command,
        Some(CliCommands::Totp {
            command: TotpCommands::Set { .. }
        })
    ));

    let show = Cli::try_parse_from([
        "pm",
        "totp",
        "show",
        "github",
        "--copy",
        "--copy-time",
        "20",
    ])
    .unwrap();
    assert!(matches!(
        show.command,
        Some(CliCommands::Totp {
            command: TotpCommands::Show {
                copy: true,
                copy_time: Some(20),
                ..
            }
        })
    ));

    assert!(Cli::try_parse_from(["pm", "totp", "show", "--id", "7", "--copy-time", "20"]).is_err());
    for selector in [vec!["--id", "7"], vec!["work"]] {
        let watch =
            Cli::try_parse_from(["pm", "totp", "show"].into_iter().chain(selector).chain([
                "--watch",
                "--copy",
                "--copy-time",
                "20",
            ]))
            .unwrap();
        assert!(matches!(
            watch.command,
            Some(CliCommands::Totp {
                command: TotpCommands::Show {
                    watch: true,
                    copy: true,
                    copy_time: Some(20),
                    ..
                }
            })
        ));
    }
}

#[test]
fn duo_enrollment_defaults_to_hotp_and_accepts_explicit_totp() {
    let default = Cli::try_parse_from(["pm", "totp", "duo", "--id", "7"]).unwrap();
    assert!(matches!(
        default.command,
        Some(CliCommands::Totp {
            command: TotpCommands::Duo {
                mode: crate::types::OtpMode::Hotp,
                ..
            }
        })
    ));
    let totp = Cli::try_parse_from(["pm", "totp", "duo", "work", "--mode", "totp"]).unwrap();
    assert!(matches!(
        totp.command,
        Some(CliCommands::Totp {
            command: TotpCommands::Duo {
                mode: crate::types::OtpMode::Totp,
                ..
            }
        })
    ));
    assert!(Cli::try_parse_from(["pm", "totp", "duo", "--id", "7", "--mode", "push"]).is_err());
    assert!(Cli::try_parse_from(["pm", "totp", "duo"]).is_err());
}

#[test]
fn get_output_options_require_explicit_secret_disclosure() {
    let scripted =
        Cli::try_parse_from(["pm", "--json", "get", "--id", "2", "--password-only"]).unwrap();
    assert!(scripted.json);
    assert!(matches!(
        scripted.command,
        Some(CliCommands::Get {
            password_only: true,
            ..
        })
    ));

    let cli = Cli::try_parse_from(["pm", "get", "--id", "1"]).unwrap();
    assert!(matches!(
        cli.command,
        Some(CliCommands::Get {
            reveal_secrets: false,
            field: None,
            copy: false,
            ..
        })
    ));
    assert!(Cli::try_parse_from(["pm", "get", "--id", "1", "--reveal-secrets"]).is_ok());
    let cli = Cli::try_parse_from([
        "pm",
        "get",
        "--id",
        "1",
        "--field",
        "recovery-code",
        "--copy",
    ])
    .unwrap();
    assert!(
        matches!(cli.command, Some(CliCommands::Get { field: Some(ref name), copy: true, .. }) if name == "recovery-code")
    );
    // --copy alone now copies the primary secret explicitly.
    assert!(Cli::try_parse_from(["pm", "get", "--id", "1", "--copy"]).is_ok());
    for flags in [
        vec!["--copy", "--password-only"],
        vec!["--field", ""],
        vec!["--password-only", "--reveal-secrets"],
        vec!["--field", "token", "--password-only"],
        vec!["--field", "token", "--reveal-secrets"],
    ] {
        let args: Vec<_> = ["pm", "get", "--id", "1"]
            .into_iter()
            .chain(flags)
            .collect();
        assert!(Cli::try_parse_from(args).is_err());
    }
}

#[test]
fn push_cli_requires_selected_entry_and_bounded_polling() {
    use crate::cli::DuoCommands;
    let cli = Cli::try_parse_from(["pm", "duo", "enroll", "--id", "1", "--replace"]).unwrap();
    assert!(matches!(
        cli.command,
        Some(CliCommands::Duo {
            command: DuoCommands::Enroll {
                replace: true,
                mode: None,
                ..
            }
        })
    ));
    for args in [
        vec!["pm", "duo", "requests"],
        vec!["pm", "duo", "approve"],
        vec!["pm", "duo", "deny"],
        vec!["pm", "duo", "watch", "--interactive"],
        vec!["pm", "duo", "watch", "--id", "1", "--interval", "1"],
        vec!["pm", "duo", "watch", "--id", "1", "--interval", "61"],
        vec![
            "pm",
            "duo",
            "approve",
            "--id",
            "1",
            "--request",
            "x",
            "--yes",
        ],
    ] {
        assert!(Cli::try_parse_from(args).is_err());
    }
    assert!(Cli::try_parse_from(["pm", "duo", "watch", "work", "--notify"]).is_ok());
    let cli = Cli::try_parse_from([
        "pm",
        "duo",
        "watch",
        "--id",
        "1",
        "--interactive",
        "--notify",
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Some(CliCommands::Duo {
            command: DuoCommands::Watch {
                interactive: true,
                notify: true,
                ..
            }
        })
    ));
    for action in ["approve", "deny"] {
        let cli = Cli::try_parse_from(["pm", "duo", action, "--id", "1"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(CliCommands::Duo {
                command: DuoCommands::Approve { request: None, .. }
                    | DuoCommands::Deny { request: None, .. }
            })
        ));
        let cli =
            Cli::try_parse_from(["pm", "duo", action, "--id", "1", "--request", "chosen"]).unwrap();
        assert!(matches!(cli.command, Some(CliCommands::Duo {
            command: DuoCommands::Approve { request: Some(id), .. } | DuoCommands::Deny { request: Some(id), .. }
        }) if id == "chosen"));
    }
}

#[test]
fn sync_connect_requires_a_url() {
    for args in [
        vec!["pm", "sync", "pull"],
        vec![
            "pm",
            "sync",
            "connect",
            "https://sync.example",
            "--token-file",
            "token",
        ],
    ] {
        assert!(Cli::try_parse_from(args).is_ok());
    }
    assert!(Cli::try_parse_from(["pm", "sync", "connect"]).is_err());
}

#[test]
fn config_arguments_map_to_the_same_config_changes() {
    let Some(CliCommands::Config(args)) = Cli::try_parse_from([
        "pm",
        "config",
        "--length",
        "24",
        "--stats",
        "true",
        "--copy",
        "false",
        "--password-copy",
        "true",
        "--clipboard-timeout",
        "9",
        "--unlock-timeout",
        "15m",
        "--password-history-limit",
        "3",
        "--trash-retention-days",
        "7",
        "--server-port",
        "4242",
        "--ssh-agent",
        "true",
        "--sync-automatic",
        "false",
        "--default-vault",
        "work.enc",
        "--new-vault-storage",
        "transaction",
    ])
    .unwrap()
    .command
    else {
        panic!("expected the config command");
    };
    let changes = crate::config::ConfigChanges::from(args);
    assert!(!changes.reset && !changes.clear_default_vault);
    assert_eq!(changes.genpass_length, Some(24));
    assert_eq!(changes.genpass_stats, Some(true));
    assert_eq!(changes.genpass_copy, Some(false));
    assert_eq!(changes.password_copy, Some(true));
    assert_eq!(changes.clipboard_timeout, Some(9));
    assert_eq!(changes.unlock_timeout, Some(15 * 60));
    assert_eq!(changes.password_history_limit, Some(3));
    assert_eq!(changes.trash_retention_days, Some(7));
    assert_eq!(changes.server_port, Some(4242));
    assert_eq!(changes.ssh_agent, Some(true));
    assert_eq!(changes.sync_automatic, Some(false));
    assert_eq!(changes.default_vault.as_deref(), Some("work.enc"));
    assert_eq!(
        changes.new_vault_storage,
        Some(crate::types::StorageFormat::Transaction)
    );
    assert!(changes.desktop_appearance.is_none() && changes.sync_server_url.is_none());
}
