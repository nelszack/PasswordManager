use crate::file::{AtomicWriteMode, atomic_write_private};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, Default)]
#[serde(default)]
pub struct Config {
    pub genpass: GeneratorConfig,
    pub clipboard: ClipboardConfig,
    pub unlock: UnlockConfig,
    pub copy: CopyConfig,
    #[serde(default)]
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub server: ServerConfig,
    pub desktop: DesktopConfig,
    pub sync: SyncConfig,
    pub storage: StorageConfig,
}

/// How the desktop saves vaults (docs/storage-log.md).
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, Default)]
#[serde(default)]
pub struct StorageConfig {
    /// The format of vaults this desktop creates (`pm new`, the desktop app).
    /// Existing vaults never change format without `pm storage migrate`.
    /// Transaction storage is opt-in: older releases cannot open it.
    pub new_vaults: crate::types::StorageFormat,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct SyncConfig {
    pub server_url: String,
    pub automatic: bool,
}
impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            automatic: true,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Appearance {
    /// Follow the operating system's light or dark setting.
    #[default]
    System,
    Dark,
    Light,
    HighContrast,
}

impl std::fmt::Display for Appearance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::System => "Match system",
            Self::Dark => "Dark",
            Self::Light => "Light",
            Self::HighContrast => "High contrast",
        })
    }
}

/// What closing the desktop window does while a vault is unlocked.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CloseAction {
    /// Ask each time: lock, or keep the vault open for the browser and CLI.
    #[default]
    Ask,
    Lock,
    KeepUnlocked,
}

impl std::fmt::Display for CloseAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ask => "Ask each time",
            Self::Lock => "Lock the vault",
            Self::KeepUnlocked => "Keep it unlocked for the browser and CLI",
        })
    }
}

/// Text and control sizes offered by the desktop app, in percent.
pub const DESKTOP_SCALES: [u16; 6] = [100, 115, 130, 150, 175, 200];

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct DesktopConfig {
    pub appearance: Appearance,
    pub scale: u16,
    pub close_action: CloseAction,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            appearance: Appearance::System,
            close_action: CloseAction::Ask,
            scale: 100,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct GeneratorConfig {
    /// Must be within the shared generator range, as `pm config` enforces.
    #[serde(deserialize_with = "generator_length")]
    pub length: u8,
    pub stats: bool,
    pub copy: bool,
}
fn generator_length<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
    let length = u8::deserialize(deserializer)?;
    if crate::password::LENGTH_RANGE.contains(&length) {
        Ok(length)
    } else {
        Err(serde::de::Error::custom(crate::password::length_error()))
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct CopyConfig {
    pub passwords: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct ClipboardConfig {
    pub timeout: u8,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct UnlockConfig {
    pub timeout: u64,
    pub vault_id: Option<String>,
}

impl Config {
    /// Whether moving to `next` changes what a running service reads only at
    /// start: recovery limits and the SSH agent. Every client asks this one
    /// question after saving or reloading settings.
    pub fn restart_required_by(&self, next: &Config) -> bool {
        self.recovery != next.recovery || self.server.ssh_agent != next.server.ssh_agent
    }
}

/// Configuration changes are independent of any argument parser.
#[derive(Default)]
pub struct ConfigChanges {
    pub reset: bool,
    pub genpass_length: Option<u8>,
    pub genpass_stats: Option<bool>,
    pub genpass_copy: Option<bool>,
    pub password_copy: Option<bool>,
    pub clipboard_timeout: Option<u8>,
    pub unlock_timeout: Option<u64>,
    pub password_history_limit: Option<usize>,
    pub trash_retention_days: Option<u64>,
    pub default_vault: Option<String>,
    /// Return to automatic vault selection without resetting other settings.
    pub clear_default_vault: bool,
    pub desktop_appearance: Option<Appearance>,
    pub desktop_scale: Option<u16>,
    pub desktop_close_action: Option<CloseAction>,
    pub sync_server_url: Option<String>,
    pub sync_automatic: Option<bool>,
    pub ssh_agent: Option<bool>,
    pub new_vault_storage: Option<crate::types::StorageFormat>,
}

/// Shared duration syntax for CLI arguments and desktop settings.
pub fn parse_duration(value: &str) -> Result<u64, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    let (number, multiplier) = match value.as_bytes().last().copied() {
        Some(b's') => (&value[..value.len() - 1], 1),
        Some(b'm') => (&value[..value.len() - 1], 60),
        Some(b'h') => (&value[..value.len() - 1], 60 * 60),
        Some(b'd') => (&value[..value.len() - 1], 24 * 60 * 60),
        Some(byte) if byte.is_ascii_digit() => (value, 1),
        _ => return Err("use seconds or a suffix such as 15m, 1h, or 1d".to_string()),
    };
    number
        .parse::<u64>()
        .map_err(|_| "duration must be a positive whole number".to_string())?
        .checked_mul(multiplier)
        .ok_or_else(|| "duration is too large".to_string())
}

/// The local service. It has no address to configure: it listens on a
/// private endpoint named after the data directory (`pm_platform::endpoint`).
/// A `port` key left by older releases is ignored and dropped on the next save.
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, Default)]
#[serde(default)]
pub struct ServerConfig {
    /// Serve Ed25519 SSH-key items through a local SSH agent socket.
    pub ssh_agent: bool,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct RecoveryConfig {
    pub password_history_limit: usize,
    /// Zero disables automatic trash expiration.
    pub trash_retention_days: u64,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            password_history_limit: 10,
            trash_retention_days: 0,
        }
    }
}

impl Default for GeneratorConfig {
    fn default() -> Self {
        Self {
            length: crate::password::DEFAULT_LENGTH,
            stats: false,
            copy: true,
        }
    }
}

impl Default for CopyConfig {
    fn default() -> Self {
        Self { passwords: true }
    }
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self { timeout: 15 }
    }
}

impl Default for UnlockConfig {
    fn default() -> Self {
        Self {
            timeout: 15 * 60,
            vault_id: None,
        }
    }
}

fn write_file(config: &Config, config_path: &Path) -> Result<(), String> {
    let toml_string = toml::to_string(config)
        .map_err(|error| format!("could not encode configuration: {error}"))?;
    atomic_write_private(
        config_path,
        toml_string.as_bytes(),
        AtomicWriteMode::Replace,
    )
    .map_err(|error| format!("could not save configuration: {error}"))
}
fn default_config(write_to_file: bool, config_path: &Path) -> Result<Config, String> {
    let config = Config::default();
    if write_to_file {
        write_file(&config, config_path)?;
    }
    Ok(config)
}
fn is_config(config_path: &Path) -> bool {
    config_path.exists()
}

fn has_missing_fields(current: &serde_json::Value, complete: &serde_json::Value) -> bool {
    let serde_json::Value::Object(complete) = complete else {
        return false;
    };
    let serde_json::Value::Object(current) = current else {
        return true;
    };
    complete.iter().any(|(name, complete_value)| {
        !complete_value.is_null()
            && current
                .get(name)
                .is_none_or(|current_value| has_missing_fields(current_value, complete_value))
    })
}

pub fn try_read_config(config_path: &Path) -> Result<Config, String> {
    if !is_config(config_path) {
        return default_config(true, config_path);
    }
    let txt = fs::read_to_string(config_path).map_err(|error| {
        format!(
            "could not read configuration at {}: {error}",
            config_path.display()
        )
    })?;
    let config: Config = toml::from_str(&txt).map_err(|error| {
        format!(
            "invalid configuration at {}; the file was left unchanged: {error}",
            config_path.display()
        )
    })?;
    let current: serde_json::Value = toml::from_str(&txt)
        .map_err(|error| format!("could not inspect configuration fields: {error}"))?;
    let complete = serde_json::to_value(&config)
        .map_err(|error| format!("could not inspect configuration defaults: {error}"))?;
    if has_missing_fields(&current, &complete) {
        write_file(&config, config_path)?;
    }
    Ok(config)
}

/// The configured clipboard timeout, for copies that ask for "the
/// configured one" (browser copies send no timeout of their own). Read
/// without creating or rewriting the file; a missing or unreadable file uses
/// the default. The file is reparsed only when its size or modification time
/// changes, not on every copy.
pub fn clipboard_timeout() -> u8 {
    clipboard_timeout_at(&crate::file::config_dir().join("config.toml"))
}

pub(crate) fn clipboard_timeout_at(path: &Path) -> u8 {
    type Stamp = (std::path::PathBuf, u64, std::time::SystemTime);
    static CACHE: std::sync::Mutex<Option<(Stamp, u8)>> = std::sync::Mutex::new(None);
    let parse = || {
        fs::read_to_string(path)
            .ok()
            .and_then(|text| toml::from_str::<Config>(&text).ok())
            .unwrap_or_default()
            .clipboard
            .timeout
    };
    let Some(stamp) = fs::metadata(path)
        .ok()
        .and_then(|meta| Some((path.to_owned(), meta.len(), meta.modified().ok()?)))
    else {
        return parse();
    };
    let mut cache = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((cached, timeout)) = cache.as_ref()
        && *cached == stamp
    {
        return *timeout;
    }
    let timeout = parse();
    *cache = Some((stamp, timeout));
    timeout
}

#[cfg(test)]
fn read_config(config_path: &Path) -> Config {
    try_read_config(config_path).expect("test configuration should be valid")
}

#[cfg(test)]
fn default_test_config(write_to_file: bool, config_path: &Path) -> Config {
    default_config(write_to_file, config_path).expect("test configuration should be writable")
}

pub fn try_update(
    mut config: Config,
    modify: impl Into<ConfigChanges>,
    config_path: &Path,
) -> Result<Config, String> {
    let modify = modify.into();
    if modify.reset {
        config = Config::default();
    }
    if let Some(i) = modify.genpass_length {
        if !crate::password::LENGTH_RANGE.contains(&i) {
            return Err(crate::password::length_error());
        }
        config.genpass.length = i;
    }
    if let Some(i) = modify.genpass_stats {
        config.genpass.stats = i
    }
    if let Some(i) = modify.genpass_copy {
        config.genpass.copy = i
    }
    if let Some(i) = modify.password_copy {
        config.copy.passwords = i
    }
    if let Some(i) = modify.clipboard_timeout {
        config.clipboard.timeout = i
    }
    if let Some(i) = modify.unlock_timeout {
        config.unlock.timeout = i
    }
    if let Some(i) = modify.password_history_limit {
        config.recovery.password_history_limit = i;
    }
    if let Some(i) = modify.trash_retention_days {
        config.recovery.trash_retention_days = i;
    }
    if let Some(appearance) = modify.desktop_appearance {
        config.desktop.appearance = appearance;
    }
    if let Some(action) = modify.desktop_close_action {
        config.desktop.close_action = action;
    }
    if let Some(scale) = modify.desktop_scale {
        if !DESKTOP_SCALES.contains(&scale) {
            return Err("interface scale must be 100, 115, 130, 150, 175, or 200 percent".into());
        }
        config.desktop.scale = scale;
    }
    if modify.clear_default_vault {
        config.unlock.vault_id = None;
    }
    if let Some(vault_id) = modify.default_vault {
        crate::vault::validate_vault_filename(&vault_id).map_err(|error| error.to_string())?;
        config.unlock.vault_id = Some(vault_id);
    }
    if let Some(url) = modify.sync_server_url {
        if !url.is_empty() {
            crate::cloud::validate_server_url(&url)?;
        }
        let url = url.trim_end_matches('/').to_owned();
        config.sync.server_url = url;
    }
    if let Some(automatic) = modify.sync_automatic {
        config.sync.automatic = automatic;
    }
    if let Some(enabled) = modify.ssh_agent {
        config.server.ssh_agent = enabled;
    }
    if let Some(format) = modify.new_vault_storage {
        config.storage.new_vaults = format;
    }
    write_file(&config, config_path)?;
    Ok(config)
}

#[cfg(test)]
fn update(config: Config, modify: impl Into<ConfigChanges>, config_path: &Path) {
    let _ =
        try_update(config, modify, config_path).expect("test configuration update should succeed");
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod test;
