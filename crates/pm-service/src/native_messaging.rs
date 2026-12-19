//! Registering the browser bridge. Browsers start `pm-bridge` (crates/pm-bridge)
//! through a native-messaging manifest; this module writes that manifest and
//! links (Unix) or copies (Windows) the bridge installed beside `pm` into the
//! data directory, so the manifest's path survives moving or updating `pm`.
#[cfg(target_os = "windows")]
use crate::file::hidden_windows_command;
use crate::{cli::NativeBrowser, file::data_dir};
use directories::BaseDirs;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

const HOST_NAME: &str = "com.myproject.password_manager";
#[cfg(not(target_os = "windows"))]
const BRIDGE_BINARY: &str = "pm-bridge";
#[cfg(target_os = "windows")]
const BRIDGE_BINARY: &str = "pm-bridge.exe";
/// What registrations before the bridge started: `pm` itself under this name.
#[cfg(not(target_os = "windows"))]
const LEGACY_HOST_BINARY: &str = "pm-native-host";
#[cfg(target_os = "windows")]
const LEGACY_HOST_BINARY: &str = "pm-native-host.exe";
/// Beside a copied bridge, the `pm` it opens for `openDesktop`; read by
/// pm-bridge's `desktop.rs`.
#[cfg(any(target_os = "windows", test))]
const DESKTOP_EXECUTABLE_FILE: &str = "desktop-executable.json";

/// Whether a browser started this `pm` through a registration from before the
/// bridge. It cannot serve the browser; it only says how to re-register.
pub fn invoked_as_legacy_host() -> bool {
    std::env::args_os()
        .next()
        .and_then(|path| PathBuf::from(path).file_name().map(|name| name.to_owned()))
        .is_some_and(|name| name == LEGACY_HOST_BINARY)
}

/// The add-on ID in the packaged Firefox manifest (`scripts/firefox_manifest.cjs`).
pub const FIREFOX_EXTENSION_ID: &str = "password-manager@nelszack.dev";
/// Chrome-family ID fixed by the public `key` in extension/manifest.json, so an
/// unpacked install has the same ID on every machine and path.
pub const CHROME_EXTENSION_ID: &str = "gcbamiglphlendkfgibjnnnfgldalnci";

/// The browser-specific allow list for a native host manifest.
fn manifest_allow_list(extension_id: &str, browser: NativeBrowser) -> (&'static str, Value) {
    match browser {
        NativeBrowser::Firefox => ("allowed_extensions", json!([extension_id])),
        _ => (
            "allowed_origins",
            json!([format!("chrome-extension://{extension_id}/")]),
        ),
    }
}

pub fn install(extension_id: Option<&str>, browser: NativeBrowser) -> Result<PathBuf, String> {
    let extension_id = match (extension_id, browser) {
        (Some(id), _) => id,
        (None, NativeBrowser::Firefox) => FIREFOX_EXTENSION_ID,
        (None, _) => CHROME_EXTENSION_ID,
    };
    validate_extension_id(extension_id, browser)?;
    let base_dirs =
        BaseDirs::new().ok_or_else(|| "could not locate the user config directory".to_string())?;
    let host_dir = data_dir().join("native-messaging");
    fs::create_dir_all(&host_dir)
        .map_err(|error| format!("could not create {}: {error}", host_dir.display()))?;
    let host_path = host_dir.join(BRIDGE_BINARY);
    install_host_link(&host_path)?;
    // The manifest no longer names it; a Windows browser still running it
    // keeps the file until it closes.
    let _ = fs::remove_file(host_dir.join(LEGACY_HOST_BINARY));

    let manifest_dir = native_manifest_dir(&base_dirs, browser, &host_dir);
    fs::create_dir_all(&manifest_dir)
        .map_err(|error| format!("could not create {}: {error}", manifest_dir.display()))?;
    let manifest_path = manifest_dir.join(manifest_file_name(browser));
    let (allow_key, allowed) = manifest_allow_list(extension_id, browser);
    let mut manifest = json!({
        "name": HOST_NAME,
        "description": "Password Manager browser bridge",
        "path": host_path,
        "type": "stdio",
    });
    manifest[allow_key] = allowed;
    let encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| format!("could not encode native host manifest: {error}"))?;
    fs::write(&manifest_path, encoded)
        .map_err(|error| format!("could not write {}: {error}", manifest_path.display()))?;
    register_manifest(&manifest_path, browser)?;
    Ok(manifest_path)
}

pub fn update() -> Result<PathBuf, String> {
    update_host_in(&data_dir().join("native-messaging"))
}

fn update_host_in(host_dir: &Path) -> Result<PathBuf, String> {
    let host_path = host_dir.join(BRIDGE_BINARY);
    fs::symlink_metadata(&host_path).map_err(|error| {
        format!(
            "could not find the registered browser bridge at {}: {error}; run pm native-host \
             install first",
            host_path.display()
        )
    })?;
    install_host_link(&host_path)?;
    Ok(host_path)
}

#[derive(Clone, Copy)]
#[cfg_attr(not(test), allow(dead_code))]
enum NativePlatform {
    Linux,
    Macos,
    Windows,
}

fn native_manifest_dir(base_dirs: &BaseDirs, browser: NativeBrowser, host_dir: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    let platform = NativePlatform::Linux;
    #[cfg(target_os = "macos")]
    let platform = NativePlatform::Macos;
    #[cfg(target_os = "windows")]
    let platform = NativePlatform::Windows;
    native_manifest_dir_for(
        base_dirs.config_dir(),
        base_dirs.home_dir(),
        browser,
        host_dir,
        platform,
    )
}

/// On Windows every browser's manifest lives in the host directory, so the
/// Firefox manifest (with its different allow list) gets its own name.
fn manifest_file_name(browser: NativeBrowser) -> String {
    match browser {
        NativeBrowser::Firefox => format!("{HOST_NAME}.firefox.json"),
        _ => format!("{HOST_NAME}.json"),
    }
}

fn native_manifest_dir_for(
    config_dir: &Path,
    home_dir: &Path,
    browser: NativeBrowser,
    host_dir: &Path,
    platform: NativePlatform,
) -> PathBuf {
    match (platform, browser) {
        (NativePlatform::Linux, NativeBrowser::Firefox) => {
            return home_dir.join(".mozilla").join("native-messaging-hosts");
        }
        (NativePlatform::Macos, NativeBrowser::Firefox) => {
            return config_dir.join("Mozilla").join("NativeMessagingHosts");
        }
        _ => {}
    }
    let browser_dir = match (platform, browser) {
        (NativePlatform::Linux, NativeBrowser::Chrome) => PathBuf::from("google-chrome"),
        (NativePlatform::Linux, NativeBrowser::Chromium) => PathBuf::from("chromium"),
        (NativePlatform::Linux, NativeBrowser::Helium) => PathBuf::from("net.imput.helium"),
        (NativePlatform::Macos, NativeBrowser::Chrome) => Path::new("Google").join("Chrome"),
        (NativePlatform::Macos, NativeBrowser::Chromium) => PathBuf::from("Chromium"),
        (NativePlatform::Macos, NativeBrowser::Helium) => PathBuf::from("net.imput.helium"),
        (NativePlatform::Windows, _) => return host_dir.to_path_buf(),
        (_, NativeBrowser::Firefox) => unreachable!("handled above"),
    };
    config_dir.join(browser_dir).join("NativeMessagingHosts")
}

/// `pm`, and the bridge installed beside it.
fn installed_bridge() -> Result<(PathBuf, PathBuf), String> {
    let executable = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|error| format!("could not locate the pm executable: {error}"))?;
    let bridge = executable.with_file_name(BRIDGE_BINARY);
    if !bridge.is_file() {
        return Err(format!(
            "could not find {} beside pm at {}; install both from the same release",
            BRIDGE_BINARY,
            bridge.display()
        ));
    }
    Ok((executable, bridge))
}

#[cfg(unix)]
fn install_host_link(host_path: &Path) -> Result<(), String> {
    use std::os::unix::fs::symlink;

    let (_, executable) = installed_bridge()?;
    if let Ok(metadata) = fs::symlink_metadata(host_path) {
        if metadata.file_type().is_symlink()
            && fs::read_link(host_path).ok().as_deref() == Some(executable.as_path())
        {
            return Ok(());
        }
        if !metadata.file_type().is_symlink() {
            return Err(format!(
                "refusing to replace non-symlink host executable at {}",
                host_path.display()
            ));
        }
    }
    let staged = host_path.with_extension(format!("update-{}", std::process::id()));
    symlink(&executable, &staged)
        .map_err(|error| format!("could not stage {}: {error}", host_path.display()))?;
    let result = fs::rename(&staged, host_path);
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result.map_err(|error| format!("could not update {}: {error}", host_path.display()))
}

#[cfg(target_os = "windows")]
fn install_host_link(host_path: &Path) -> Result<(), String> {
    // A copy, so updating pm never fights a bridge the browser is running.
    let (executable, bridge) = installed_bridge()?;
    fs::copy(&bridge, host_path).map_err(|error| {
        format!(
            "could not install {}: {error}; fully close the browser, then rerun pm native-host \
             update",
            host_path.display()
        )
    })?;
    record_desktop_executable(host_path, &executable)
}

#[cfg(any(target_os = "windows", test))]
fn record_desktop_executable(host_path: &Path, executable: &Path) -> Result<(), String> {
    let path = host_path.with_file_name(DESKTOP_EXECUTABLE_FILE);
    let encoded = serde_json::to_vec(executable)
        .map_err(|error| format!("could not encode desktop executable path: {error}"))?;
    fs::write(&path, encoded).map_err(|error| {
        format!(
            "could not record desktop executable at {}: {error}",
            path.display()
        )
    })
}

#[cfg(not(target_os = "windows"))]
fn register_manifest(_manifest_path: &Path, _browser: NativeBrowser) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "windows")]
fn register_manifest(manifest_path: &Path, browser: NativeBrowser) -> Result<(), String> {
    let vendor = windows_registry_vendor(browser);
    let registry_key = format!(r"HKCU\Software\{vendor}\NativeMessagingHosts\{HOST_NAME}");
    let absolute_manifest = fs::canonicalize(manifest_path)
        .map_err(|error| format!("could not resolve {}: {error}", manifest_path.display()))?;
    let status = hidden_windows_command("reg.exe")
        .args(["ADD", &registry_key, "/ve", "/t", "REG_SZ", "/d"])
        .arg(&absolute_manifest)
        .arg("/f")
        .status()
        .map_err(|error| format!("could not run reg.exe: {error}"))?;
    if !status.success() {
        return Err(format!(
            "could not register the native host in {registry_key}"
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "windows", test))]
fn windows_registry_vendor(browser: NativeBrowser) -> &'static str {
    match browser {
        NativeBrowser::Chrome => "Google\\Chrome",
        NativeBrowser::Chromium => "Chromium",
        // Helium currently discovers native hosts through Chromium's registry
        // location rather than a Helium-specific vendor key.
        NativeBrowser::Helium => "Chromium",
        NativeBrowser::Firefox => "Mozilla",
    }
}

fn validate_extension_id(extension_id: &str, browser: NativeBrowser) -> Result<(), String> {
    if browser == NativeBrowser::Firefox {
        // Firefox add-on IDs are email-like or a braced UUID.
        let email = extension_id.split_once('@').is_some_and(|(local, domain)| {
            let allowed = |part: &str| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
            };
            allowed(local) && allowed(domain)
        });
        let uuid = extension_id.len() == 38
            && extension_id.starts_with('{')
            && extension_id.ends_with('}')
            && extension_id[1..37].bytes().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            });
        return if extension_id.len() <= 80 && (email || uuid) {
            Ok(())
        } else {
            Err("Firefox add-on IDs look like name@example.com or {UUID}".to_string())
        };
    }
    if extension_id.len() == 32
        && extension_id
            .bytes()
            .all(|byte| (b'a'..=b'p').contains(&byte))
    {
        Ok(())
    } else {
        Err("extension ID must be 32 lowercase letters in the range a-p".to_string())
    }
}

#[cfg(test)]
#[path = "native_messaging_tests.rs"]
mod tests;
