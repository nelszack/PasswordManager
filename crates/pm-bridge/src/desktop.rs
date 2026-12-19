//! `openDesktop`: start `pm gui` from the installation the bridge belongs to.
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(not(target_os = "windows"))]
const PM: &str = "pm";
#[cfg(target_os = "windows")]
const PM: &str = "pm.exe";
/// Written by `pm native-host install` beside a copied bridge (Windows).
pub(crate) const DESKTOP_EXECUTABLE_FILE: &str = "desktop-executable.json";
/// A build without the desktop app, or one that cannot start, exits sooner.
const EARLY_EXIT: Duration = Duration::from_millis(500);

pub(crate) fn launch(item: Option<usize>) -> Result<(), String> {
    let bridge = std::env::current_exe()
        .map_err(|error| format!("could not locate the bridge executable: {error}"))?;
    let mut command = command(&desktop_executable(&bridge)?);
    if let Some(id) = item {
        command.arg("--open").arg(id.to_string());
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not open the desktop app: {error}"))?;
    let started = Instant::now();
    while started.elapsed() < EARLY_EXIT {
        match child.try_wait() {
            // A window already open takes the request and this one exits.
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => {
                return Err(
                    "The desktop app could not start. Run pm gui to see why; a build \
                            without desktop support cannot open it."
                        .into(),
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => return Err(format!("could not open the desktop app: {error}")),
        }
    }
    // Reap the app when it exits without holding a bridge worker.
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// The `pm` executable installed with this bridge: the one recorded beside a
/// copied bridge, else the bridge's sibling (Unix registers a link to it).
pub(crate) fn desktop_executable(bridge: &Path) -> Result<PathBuf, String> {
    let hint = "Run pm native-host install with the pm executable you use.";
    let bridge = fs::canonicalize(bridge)
        .map_err(|error| format!("could not resolve the bridge executable: {error}. {hint}"))?;
    let recorded = fs::read(bridge.with_file_name(DESKTOP_EXECUTABLE_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PathBuf>(&bytes).ok())
        .filter(|path| path.is_absolute())
        .and_then(|path| fs::canonicalize(path).ok());
    recorded
        .or_else(|| Some(bridge.with_file_name(PM)))
        .filter(|path| path.is_file() && path.file_name().is_some_and(|name| name == PM))
        .ok_or_else(|| format!("The pm executable could not be found. {hint}"))
}

fn command(executable: &Path) -> Command {
    #[cfg(target_os = "windows")]
    let mut command = pm_platform::file::hidden_windows_command(executable);
    #[cfg(not(target_os = "windows"))]
    let mut command = Command::new(executable);
    // The app must never inherit native messaging's framed stdin/stdout pipes.
    command
        .arg("gui")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_desktop_app_is_the_recorded_pm_or_the_bridges_sibling() {
        let root = tempfile::tempdir().unwrap();
        let install = root.path().join("bin");
        let copies = root.path().join("native-messaging");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&copies).unwrap();
        let bridge = install.join("pm-bridge");
        fs::write(&bridge, b"bridge").unwrap();
        let missing = desktop_executable(&bridge).unwrap_err();
        assert!(missing.contains("pm native-host install"), "{missing}");

        let pm = install.join(PM);
        fs::write(&pm, b"pm").unwrap();
        assert_eq!(
            desktop_executable(&bridge).unwrap(),
            fs::canonicalize(&pm).unwrap()
        );

        // A copied bridge uses the recorded executable, and only a pm.
        let copy = copies.join("pm-bridge");
        fs::write(&copy, b"bridge").unwrap();
        let record = copies.join(DESKTOP_EXECUTABLE_FILE);
        fs::write(&record, serde_json::to_vec(&pm).unwrap()).unwrap();
        assert_eq!(
            desktop_executable(&copy).unwrap(),
            fs::canonicalize(&pm).unwrap()
        );
        fs::write(&record, serde_json::to_vec(&bridge).unwrap()).unwrap();
        assert!(desktop_executable(&copy).is_err());
        fs::write(&record, b"\"relative/pm\"").unwrap();
        assert!(desktop_executable(&copy).is_err());
    }
}
