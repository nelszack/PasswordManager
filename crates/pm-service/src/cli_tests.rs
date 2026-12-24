use super::*;
use clap::{Command, CommandFactory, Parser};

// Share parser/assertion plumbing while keeping each argv and match visible.
macro_rules! assert_command {
    ($args:expr, $pattern:pat $(if $guard:expr)? $(,)?) => {
        assert!(matches!(
            Cli::try_parse_from($args).unwrap().command,
            Some($pattern) $(if $guard)?
        ));
    };
}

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
fn the_removed_port_options_are_rejected() {
    assert!(Cli::try_parse_from(["pm", "--port", "8787", "status"]).is_err());
    assert!(Cli::try_parse_from(["pm", "config", "--server-port", "8787"]).is_err());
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
    assert_command!(
        [
            "pm",
            "vaults",
            "delete",
            "--key",
            "./shared.key",
            "--keep-key",
        ],
        CliCommands::Vaults {
            command: Some(VaultsCommand::Delete { keep_key: true, .. }),
            ..
        }
    );
    assert!(Cli::try_parse_from(["pm", "vaults", "delete", "--keep-key"]).is_err());
}

#[test]
fn storage_commands_parse_and_rotation_keys_are_optional() {
    use crate::cli::StorageCommands;
    for (args, expected) in [
        (vec!["pm", "storage", "status"], "status"),
        (vec!["pm", "storage", "compact"], "compact"),
        (vec!["pm", "storage", "rotate-key", "--yes"], "rotate"),
        (
            vec!["pm", "storage", "rotate-key", "--key", "a.key"],
            "rotate with key",
        ),
    ] {
        let Some(CliCommands::Storage { command }) = Cli::try_parse_from(args).unwrap().command
        else {
            panic!("expected a storage command");
        };
        let name = match command {
            StorageCommands::Status => "status",
            StorageCommands::Compact => "compact",
            StorageCommands::RotateKey {
                key: None,
                yes: true,
            } => "rotate",
            StorageCommands::RotateKey {
                key: Some(_),
                yes: false,
            } => "rotate with key",
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(name, expected);
    }
    assert!(Cli::try_parse_from(["pm", "storage"]).is_err());
    assert!(Cli::try_parse_from(["pm", "storage", "compact", "--yes"]).is_err());
    // Vaults are always transaction storage: the old switches are gone.
    for args in [
        vec!["pm", "storage", "migrate", "--yes"],
        vec!["pm", "storage", "discard-recovery"],
        vec!["pm", "config", "--new-vault-storage", "transaction"],
    ] {
        assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
    }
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
    assert_command!(
        [
            "pm",
            "native-host",
            "install",
            "--extension-id",
            "abcdefghijklmnopabcdefghijklmnop",
            "--browser",
            "chromium",
        ],
        CliCommands::NativeHost {
            command: NativeHostCommands::Install {
                browser: NativeBrowser::Chromium,
                ..
            }
        }
    );
}

#[test]
fn test_encrypted_backup_commands_parse() {
    assert_command!(
        [
            "pm",
            "backup",
            "create",
            "--path",
            "vault.pmbackup",
            "--force",
        ],
        CliCommands::Backup {
            command: BackupCommands::Create { force: true, .. }
        }
    );

    assert_command!(
        [
            "pm",
            "backup",
            "restore",
            "--path",
            "vault.pmbackup",
            "--key",
            "backup.key",
        ],
        CliCommands::Backup {
            command: BackupCommands::Restore {
                key_path: Some(_),
                ..
            }
        }
    );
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
    assert_command!(
        [
            "pm",
            "audit",
            "--stale-days",
            "365",
            "--breaches",
            "--require-totp",
        ],
        CliCommands::Audit {
            stale_days: Some(365),
            breaches: true,
            require_totp: true,
        }
    );
}

#[test]
fn typed_items_multiple_urls_and_list_options_parse() {
    assert_command!([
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
    ], CliCommands::Add {
            kind: ItemKind::Wifi,
            url,
            ..
        } if url.len() == 2);

    assert_command!(
        [
            "pm",
            "view",
            "--type",
            "payment-card",
            "--sort",
            "modified",
            "--descending",
        ],
        CliCommands::View(ListArgs {
            kind: Some(ItemKind::PaymentCard),
            sort: SortField::Modified,
            descending: true,
            ..
        })
    );

    assert!(Cli::try_parse_from(["pm", "search", "--type", "secure-note"]).is_ok());
    assert!(
        Cli::try_parse_from(["pm", "update", "--id", "1", "--url", "a", "--clear-urls"]).is_err()
    );

    assert_command!(
        [
            "pm",
            "import",
            "--path",
            "vault.csv",
            "--preview",
            "--conflicts",
            "replace",
        ],
        CliCommands::Import {
            preview: true,
            conflicts: crate::types::ConflictPolicy::Replace,
            ..
        }
    );
    assert!(
        Cli::try_parse_from(["pm", "import", "--path", "vault.csv", "--key", "key.bin"]).is_err()
    );

    assert_command!(["pm", "export", "--path", "vault.json", "--force"], CliCommands::Export { path, force, .. } if path == "vault.json" && force);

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
    assert_command!(
        ["pm", "totp", "set", "--id", "7"],
        CliCommands::Totp {
            command: TotpCommands::Set { .. }
        }
    );

    assert_command!(
        [
            "pm",
            "totp",
            "show",
            "github",
            "--copy",
            "--copy-time",
            "20",
        ],
        CliCommands::Totp {
            command: TotpCommands::Show {
                copy: true,
                copy_time: Some(20),
                ..
            }
        }
    );

    assert!(Cli::try_parse_from(["pm", "totp", "show", "--id", "7", "--copy-time", "20"]).is_err());
    for selector in [vec!["--id", "7"], vec!["work"]] {
        assert_command!(
            ["pm", "totp", "show"].into_iter().chain(selector).chain([
                "--watch",
                "--copy",
                "--copy-time",
                "20",
            ]),
            CliCommands::Totp {
                command: TotpCommands::Show {
                    watch: true,
                    copy: true,
                    copy_time: Some(20),
                    ..
                }
            }
        );
    }
}

#[test]
fn duo_enrollment_defaults_to_hotp_and_accepts_explicit_totp() {
    assert_command!(
        ["pm", "totp", "duo", "--id", "7"],
        CliCommands::Totp {
            command: TotpCommands::Duo {
                mode: crate::types::OtpMode::Hotp,
                ..
            }
        }
    );
    assert_command!(
        ["pm", "totp", "duo", "work", "--mode", "totp"],
        CliCommands::Totp {
            command: TotpCommands::Duo {
                mode: crate::types::OtpMode::Totp,
                ..
            }
        }
    );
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

    assert_command!(
        ["pm", "get", "--id", "1"],
        CliCommands::Get {
            reveal_secrets: false,
            field: None,
            copy: false,
            ..
        }
    );
    assert!(Cli::try_parse_from(["pm", "get", "--id", "1", "--reveal-secrets"]).is_ok());
    assert_command!([
        "pm",
        "get",
        "--id",
        "1",
        "--field",
        "recovery-code",
        "--copy",
    ], CliCommands::Get { field: Some(ref name), copy: true, .. } if name == "recovery-code");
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
    assert_command!(
        ["pm", "duo", "enroll", "--id", "1", "--replace"],
        CliCommands::Duo {
            command: DuoCommands::Enroll {
                replace: true,
                mode: None,
                ..
            }
        }
    );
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
    assert_command!(
        [
            "pm",
            "duo",
            "watch",
            "--id",
            "1",
            "--interactive",
            "--notify",
        ],
        CliCommands::Duo {
            command: DuoCommands::Watch {
                interactive: true,
                notify: true,
                ..
            }
        }
    );
    for action in ["approve", "deny"] {
        assert_command!(
            ["pm", "duo", action, "--id", "1"],
            CliCommands::Duo {
                command: DuoCommands::Approve { request: None, .. }
                    | DuoCommands::Deny { request: None, .. }
            }
        );
        assert_command!(["pm", "duo", action, "--id", "1", "--request", "chosen"], CliCommands::Duo {
            command: DuoCommands::Approve { request: Some(id), .. } | DuoCommands::Deny { request: Some(id), .. }
        } if id == "chosen");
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
    let settings = [
        ("--length", "24"),
        ("--stats", "true"),
        ("--copy", "false"),
        ("--password-copy", "true"),
        ("--clipboard-timeout", "9"),
        ("--unlock-timeout", "15m"),
        ("--password-history-limit", "3"),
        ("--trash-retention-days", "7"),
        ("--ssh-agent", "true"),
        ("--sync-automatic", "false"),
        ("--default-vault", "work.enc"),
    ];
    for (flag, value) in settings {
        let Some(CliCommands::Config(args)) = Cli::try_parse_from(["pm", "config", flag, value])
            .unwrap()
            .command
        else {
            panic!("expected config for {flag}");
        };
        assert!(args.has_updates(), "{flag}");
        assert!(
            Cli::try_parse_from(["pm", "config", "--reset", flag, value]).is_err(),
            "{flag}"
        );
    }
    let argv = ["pm", "config"]
        .into_iter()
        .chain(settings.into_iter().flat_map(|(flag, value)| [flag, value]));
    let Some(CliCommands::Config(args)) = Cli::try_parse_from(argv).unwrap().command else {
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
    assert_eq!(changes.ssh_agent, Some(true));
    assert_eq!(changes.sync_automatic, Some(false));
    assert_eq!(changes.default_vault.as_deref(), Some("work.enc"));
    assert!(changes.desktop_appearance.is_none() && changes.sync_server_url.is_none());
}

#[test]
fn bulk_needs_items_and_exactly_one_kind_of_change() {
    for args in [
        &["a", "b", "--add-tag", "work", "--add-tag", "aws"][..],
        &["--id", "1", "--id", "2", "--favorite"],
        &["a", "--id", "2", "--trash"],
        &["a", "--unfavorite"],
    ] {
        let args = ["pm", "bulk"].iter().chain(args);
        assert!(Cli::try_parse_from(args).is_ok());
    }
    for args in [
        &["a"][..],
        &["--trash"],
        &["a", "--trash", "--favorite"],
        &["a", "--favorite", "--unfavorite"],
        &["a", "--add-tag", "work", "--trash"],
    ] {
        let parsed = Cli::try_parse_from(["pm", "bulk"].iter().chain(args));
        assert!(parsed.is_err(), "{args:?}");
    }
}

#[test]
fn a_secret_file_replaces_the_prompt_and_excludes_generation() {
    let add = ["pm", "add", "--name", "key", "--secret-file", "id_ed25519"];
    let update = ["pm", "update", "key", "--secret-file", "id_ed25519"];
    for args in [&add[..], &update[..]] {
        assert!(Cli::try_parse_from(args).is_ok());
        assert!(Cli::try_parse_from(args.iter().chain(&["--generate"])).is_err());
    }
    assert_command!(
        ["pm", "vaults", "import", "--path", "copy.enc", "--name", "Work"],
        CliCommands::Vaults { command: Some(VaultsCommand::Import { ref name, .. }), .. }
            if name.as_deref() == Some("Work")
    );
}
