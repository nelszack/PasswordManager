use super::*;
use std::fs;

fn isolated_config() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    (directory, path)
}

#[test]
fn default_vault_selection_is_validated_and_resettable() {
    let (_directory, path) = isolated_config();
    let initial = default_test_config(true, &path);
    let updated = try_update(
        initial,
        ConfigChanges {
            default_vault: Some("selected.enc".into()),
            ..Default::default()
        },
        &path,
    )
    .unwrap();
    assert_eq!(
        read_config(&path).unlock.vault_id.as_deref(),
        Some("selected.enc")
    );
    assert!(
        try_update(
            updated.clone(),
            ConfigChanges {
                default_vault: Some("../other.enc".into()),
                ..Default::default()
            },
            &path
        )
        .is_err()
    );
    assert_eq!(read_config(&path), updated);
    let reset = try_update(
        updated,
        ConfigChanges {
            reset: true,
            ..Default::default()
        },
        &path,
    )
    .unwrap();
    assert!(reset.unlock.vault_id.is_none());
}

#[test]
fn updates_persist_all_fields_and_boundary_values() {
    for (label, length, stats, copy, password_copy, clipboard, unlock, history, retention) in [
        ("custom", 100, false, true, false, 12, 15, 25, 30),
        ("disabled timeouts", 12, false, true, true, 0, 0, 10, 0),
        (
            "maximum values",
            u8::MAX,
            true,
            false,
            false,
            u8::MAX,
            u64::MAX,
            10,
            0,
        ),
    ] {
        let (_directory, config_path) = isolated_config();
        update(
            default_test_config(true, &config_path),
            ConfigChanges {
                genpass_length: Some(length),
                genpass_stats: Some(stats),
                genpass_copy: Some(copy),
                password_copy: Some(password_copy),
                clipboard_timeout: Some(clipboard),
                unlock_timeout: Some(unlock),
                password_history_limit: Some(history),
                trash_retention_days: Some(retention),
                ..ConfigChanges::default()
            },
            &config_path,
        );
        assert_eq!(
            read_config(&config_path),
            Config {
                genpass: GeneratorConfig {
                    length,
                    stats,
                    copy
                },
                clipboard: ClipboardConfig { timeout: clipboard },
                unlock: UnlockConfig {
                    timeout: unlock,
                    vault_id: None
                },
                copy: CopyConfig {
                    passwords: password_copy,
                },
                recovery: RecoveryConfig {
                    password_history_limit: history,
                    trash_retention_days: retention
                },
                server: ServerConfig { ssh_agent: false },
                desktop: DesktopConfig::default(),
                sync: SyncConfig::default(),
                storage: StorageConfig::default(),
            },
            "{label}"
        );
    }
}

#[test]
fn defaults_and_single_field_updates_preserve_other_settings() {
    for (length, persist_defaults) in [(24, true), (50, false)] {
        let (_directory, config_path) = isolated_config();
        let original = default_test_config(persist_defaults, &config_path);
        assert_eq!(original.genpass.length, 20);
        assert!(!original.genpass.stats);
        assert!(original.genpass.copy);
        assert_eq!(original.clipboard.timeout, 15);
        assert_eq!(original.unlock.timeout, 15 * 60);
        assert!(original.copy.passwords);
        assert_eq!(original.recovery.password_history_limit, 10);
        assert_eq!(original.recovery.trash_retention_days, 0);
        let mut expected = Config::default();
        expected.genpass.length = length;
        update(
            original,
            ConfigChanges {
                genpass_length: Some(length),
                ..ConfigChanges::default()
            },
            &config_path,
        );
        assert_eq!(
            read_config(&config_path),
            expected,
            "length {length}, persisted defaults {persist_defaults}"
        );
        if !persist_defaults {
            fs::remove_file(&config_path).unwrap();
            assert_eq!(read_config(&config_path), Config::default());
        }
    }
}
#[test]
fn successive_updates_preserve_previous_changes_and_reset_restores_defaults() {
    let (_directory, config_path) = isolated_config();
    default_test_config(true, &config_path);

    update(
        read_config(&config_path),
        ConfigChanges {
            genpass_length: Some(16),
            genpass_stats: Some(true),
            ..ConfigChanges::default()
        },
        &config_path,
    );

    update(
        read_config(&config_path),
        ConfigChanges {
            genpass_copy: Some(false),
            clipboard_timeout: Some(45),
            unlock_timeout: Some(10),
            ..ConfigChanges::default()
        },
        &config_path,
    );

    let conf = read_config(&config_path);
    assert_eq!(conf.genpass.length, 16);
    assert!(conf.genpass.stats);
    assert!(!conf.genpass.copy);
    assert_eq!(conf.clipboard.timeout, 45);
    assert_eq!(conf.unlock.timeout, 10);

    // The domain API can reset and apply overrides in one update; the CLI
    // exposes reset alone. Check both against a previously customized config.
    update(
        conf,
        ConfigChanges {
            reset: true,
            genpass_length: Some(100),
            genpass_stats: Some(true),
            genpass_copy: Some(false),
            clipboard_timeout: Some(30),
            unlock_timeout: Some(5),
            ..ConfigChanges::default()
        },
        &config_path,
    );
    let reset_with_overrides = Config {
        genpass: GeneratorConfig {
            length: 100,
            stats: true,
            copy: false,
        },
        clipboard: ClipboardConfig { timeout: 30 },
        unlock: UnlockConfig {
            timeout: 5,
            vault_id: None,
        },
        ..Config::default()
    };
    assert_eq!(read_config(&config_path), reset_with_overrides);
    update(
        read_config(&config_path),
        ConfigChanges {
            reset: true,
            ..ConfigChanges::default()
        },
        &config_path,
    );
    assert_eq!(read_config(&config_path), Config::default());
}

#[test]
fn invalid_config_is_reported_without_overwriting_the_file() {
    let invalid = "[genpass]\nlength = not-a-number\n";
    let (_directory, config_path) = isolated_config();
    fs::write(&config_path, invalid).unwrap();
    let error = try_read_config(&config_path).unwrap_err();
    assert!(error.contains("left unchanged"), "{invalid:?}: {error}");
    assert_eq!(fs::read_to_string(&config_path).unwrap(), invalid);
}

#[test]
fn generator_lengths_outside_the_shared_range_are_rejected() {
    for (stored, valid) in [(0, false), (7, false), (8, true), (200, true)] {
        let (_directory, config_path) = isolated_config();
        fs::write(&config_path, format!("[genpass]\nlength = {stored}\n")).unwrap();
        let loaded = try_read_config(&config_path);
        assert_eq!(loaded.is_ok(), valid, "{stored}");
        if valid {
            assert_eq!(loaded.unwrap().genpass.length, stored);
        }
    }
}

#[test]
fn missing_settings_are_added_with_defaults() {
    let (_directory, config_path) = isolated_config();
    fs::write(
        &config_path,
        r#"[genpass]
length = 20
stats = true
copy = false

[clipboard]
timeout = 30

[unlock]
timeout = 5

[copy]
passwords = false

[recovery]
password_history_limit = 4
"#,
    )
    .unwrap();

    let config = try_read_config(&config_path).unwrap();

    assert_eq!(
        config,
        Config {
            genpass: GeneratorConfig {
                length: 20,
                stats: true,
                copy: false
            },
            clipboard: ClipboardConfig { timeout: 30 },
            unlock: UnlockConfig {
                timeout: 5,
                vault_id: None
            },
            copy: CopyConfig { passwords: false },
            recovery: RecoveryConfig {
                password_history_limit: 4,
                trash_retention_days: 0
            },
            ..Config::default()
        }
    );
    assert_eq!(try_read_config(&config_path).unwrap(), config);
    let updated = fs::read_to_string(&config_path).unwrap();
    assert!(updated.contains("scale = 100"));
    assert!(updated.contains("trash_retention_days = 0"));
    assert!(updated.contains("ssh_agent = false"));
}

#[test]
fn complete_config_is_not_rewritten_during_reads() {
    let (_directory, config_path) = isolated_config();
    let complete = r#"# Keep this comment and formatting.
[genpass]
length=12
stats=false
copy=true
[clipboard]
timeout=15
[unlock]
timeout=900
[copy]
passwords=true
[recovery]
password_history_limit=10
trash_retention_days=0
[server]
ssh_agent=false
[desktop]
appearance="dark"
scale=100
close_action="ask"
[sync]
server_url=""
automatic=true
[storage]
new_vaults="single-file"
"#;
    fs::write(&config_path, complete).unwrap();

    try_read_config(&config_path).unwrap();

    assert_eq!(fs::read_to_string(&config_path).unwrap(), complete);
}

#[test]
fn desktop_preferences_persist_without_changing_cli_defaults() {
    let (_root, path) = isolated_config();
    let initial = default_test_config(true, &path);
    let updated = try_update(
        initial.clone(),
        ConfigChanges {
            desktop_appearance: Some(Appearance::HighContrast),
            desktop_scale: Some(130),
            ..Default::default()
        },
        &path,
    )
    .unwrap();
    assert_eq!(read_config(&path), updated);
    assert_eq!(updated.genpass, initial.genpass);
    assert_eq!(updated.unlock, initial.unlock);
    assert_eq!(updated.desktop.appearance, Appearance::HighContrast);
    assert_eq!(updated.desktop.scale, 130);
    assert!(
        try_update(
            updated.clone(),
            ConfigChanges {
                desktop_scale: Some(0),
                ..Default::default()
            },
            &path
        )
        .is_err()
    );
    assert_eq!(read_config(&path), updated);
    let reset = try_update(
        updated,
        ConfigChanges {
            reset: true,
            ..Default::default()
        },
        &path,
    )
    .unwrap();
    assert_eq!(reset.desktop, DesktopConfig::default());
}

#[test]
fn new_vault_storage_defaults_to_single_file_and_is_opt_in() {
    use crate::types::StorageFormat;
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("config.toml");
    // Files written before the setting existed gain the single-file default.
    // A `port` left by protocol 11 releases is ignored.
    std::fs::write(&config_path, "[server]\nport = 7878\n").unwrap();
    assert_eq!(
        read_config(&config_path).storage.new_vaults,
        StorageFormat::SingleFile
    );
    assert!(
        std::fs::read_to_string(&config_path)
            .unwrap()
            .contains("[storage]\nnew_vaults = \"single-file\"")
    );
    update(
        read_config(&config_path),
        ConfigChanges {
            new_vault_storage: Some(StorageFormat::Transaction),
            ..ConfigChanges::default()
        },
        &config_path,
    );
    let config = read_config(&config_path);
    assert_eq!(config.storage.new_vaults, StorageFormat::Transaction);
    // The format of new vaults is read when one is created: no restart.
    assert!(!Config::default().restart_required_by(&config));
    std::fs::write(&config_path, "[storage]\nnew_vaults = \"log\"\n").unwrap();
    assert!(try_read_config(&config_path).is_err());
}

#[test]
fn clipboard_timeout_cache_follows_configuration_changes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.toml");
    let write = |timeout: u8, modified: std::time::SystemTime| {
        let mut config = Config::default();
        config.clipboard.timeout = timeout;
        std::fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
    };
    let earlier = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    write(30, earlier);
    assert_eq!(clipboard_timeout_at(&path), 30);
    // Same length, so only the modification time reveals the edit.
    write(45, earlier + std::time::Duration::from_secs(1));
    assert_eq!(clipboard_timeout_at(&path), 45);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        clipboard_timeout_at(&path),
        Config::default().clipboard.timeout
    );
}
