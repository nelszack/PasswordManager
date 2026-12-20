//! Desktop launchers point at the same executable used by the CLI and server.
use std::path::PathBuf;

/// Keep the console subsystem for CLI I/O, but release the console
/// Windows creates when the GUI executable is launched directly from Explorer.
#[cfg(all(feature = "desktop", target_os = "windows"))]
pub fn detach_private_console() {
    use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};

    let mut processes = [0_u32; 2];
    // The array is valid for the call. A count greater than its capacity means
    // other processes share the console; leave their terminal attached.
    let count = unsafe { GetConsoleProcessList(processes.as_mut_ptr(), processes.len() as u32) };
    if count == 1 && processes[0] == std::process::id() {
        // No other process uses this console, and GUI tasks use no console I/O.
        unsafe { FreeConsole() };
    }
}

/// Whether this command line (program name first) opens the desktop app, as
/// `main` dispatches it: no command or `gui`, without `--json`, `--quiet` or
/// `--install-shortcut`. Help, version and invalid input print to the terminal.
/// Startup failures of a desktop launch need a dialog, because it has no
/// terminal to show stderr.
pub fn opens_desktop_app(args: impl IntoIterator<Item = std::ffi::OsString>) -> bool {
    use crate::cli::{Cli, CliCommands};
    use clap::Parser;
    match Cli::try_parse_from(args) {
        Ok(cli) => {
            !cli.json
                && !cli.quiet
                && matches!(
                    cli.command,
                    None | Some(CliCommands::Gui {
                        install_shortcut: false,
                        ..
                    })
                )
        }
        Err(_) => false,
    }
}

/// Show a startup error in a dialog when this process runs on the user's
/// visible desktop. A scheduled task or service has no one to dismiss the
/// modal dialog, which would keep the refused process waiting; it gets stderr
/// only.
#[cfg(target_os = "windows")]
pub fn show_startup_error(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    if !on_interactive_desktop() {
        return;
    }
    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (text, caption) = (wide(message), wide("Password Manager"));
    // SAFETY: both strings are NUL-terminated and outlive the modal call; a
    // null owner window is allowed.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONERROR,
        )
    };
}

/// Outside session 0 (services) and on a window station shown to the user.
#[cfg(target_os = "windows")]
fn on_interactive_desktop() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::StationsAndDesktops::{
        GetProcessWindowStation, GetUserObjectInformationW, UOI_FLAGS, USEROBJECTFLAGS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::WSF_VISIBLE;

    let mut session = 0_u32;
    // SAFETY: the out pointer is valid for the call.
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0 || session == 0 {
        return false;
    }
    // SAFETY: the station handle is owned by the process and must not be
    // closed; the buffer is a USEROBJECTFLAGS of the size passed.
    let station = unsafe { GetProcessWindowStation() };
    if station.is_null() {
        return false;
    }
    let mut flags = USEROBJECTFLAGS::default();
    let mut needed = 0_u32;
    let read = unsafe {
        GetUserObjectInformationW(
            station,
            UOI_FLAGS,
            (&raw mut flags).cast(),
            size_of::<USEROBJECTFLAGS>() as u32,
            &mut needed,
        )
    };
    read != 0 && flags.dwFlags & WSF_VISIBLE as u32 != 0
}

pub fn install_shortcut() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        let executable = std::env::current_exe().map_err(|e| e.to_string())?;
        let base = directories::BaseDirs::new().ok_or("could not find user data directory")?;
        let applications = base.data_dir().join("applications");
        let icons = base.data_dir().join("icons/hicolor/scalable/apps");
        std::fs::create_dir_all(&applications).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&icons).map_err(|e| e.to_string())?;
        std::fs::write(
            icons.join("com.passwordmanager.Pm.svg"),
            include_bytes!("../../../assets/password-manager.svg"),
        )
        .map_err(|e| e.to_string())?;
        let path = applications.join("com.passwordmanager.Pm.desktop");
        std::fs::write(&path, launcher(&executable)?).map_err(|e| e.to_string())?;
        Ok(path)
    }
    #[cfg(not(target_os = "linux"))]
    Err("Automatic shortcut installation is currently available on Linux. Create a shortcut to the pm executable with no arguments on this platform.".into())
}

#[cfg(target_os = "linux")]
fn launcher(executable: &std::path::Path) -> Result<String, String> {
    let path = executable
        .to_str()
        .ok_or("executable path is not valid UTF-8")?;
    if path.contains(['\n', '\r', '\0']) {
        return Err("executable path contains unsupported control characters".into());
    }
    // Desktop Entry Exec has its own quoting rules, then string-value escaping.
    // Percent must be doubled so a filename cannot introduce field codes.
    let mut quoted = String::new();
    for ch in path.chars() {
        match ch {
            '%' => quoted.push_str("%%"),
            '\\' | '"' | '`' | '$' => {
                quoted.push('\\');
                quoted.push(ch);
            }
            _ => quoted.push(ch),
        }
    }
    let quoted = quoted.replace('\\', "\\\\");
    Ok(format!(
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=Password Manager\nComment=Manage your encrypted local vault\nExec=\"{quoted}\"\nIcon=com.passwordmanager.Pm\nTerminal=false\nCategories=Utility;Security;\nKeywords=password;vault;credentials;\nStartupWMClass=com.passwordmanager.Pm\n"
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn exec_quotes_paths_without_shell_expansion_or_field_code_injection() {
        let entry = launcher(std::path::Path::new("/tmp/a b/$HOME`x`%f/pm")).unwrap();
        assert!(entry.contains("Exec=\"/tmp/a b/\\\\$HOME\\\\`x\\\\`%%f/pm\"\n"));
        assert!(entry.contains("Terminal=false\n"));
        assert!(launcher(std::path::Path::new("/tmp/a\nExec=bad")).is_err());
    }
}

#[cfg(test)]
mod launch_tests {
    #[test]
    fn only_desktop_launches_get_a_startup_dialog() {
        let opens = |args: &[&str]| {
            super::opens_desktop_app(
                std::iter::once("pm")
                    .chain(args.iter().copied())
                    .map(Into::into),
            )
        };
        assert!(opens(&[]));
        assert!(opens(&["gui", "--search"]));
        assert!(opens(&["gui", "--open", "3"]));
        assert!(opens(&["--password-stdin"]));
        // Help, version and errors print to the terminal.
        for args in [
            &["--help"][..],
            &["-h"],
            &["--version"],
            &["-V"],
            &["gui", "--help"],
            &["help"],
            &["--bogus"],
            &["gui", "--open", "x"],
        ] {
            assert!(!opens(args), "{args:?}");
        }
        // Commands that never open a window.
        assert!(!opens(&["gui", "--install-shortcut"]));
        assert!(!opens(&["--json"]));
        assert!(!opens(&["--quiet", "gui"]));
        assert!(
            !opens(&["--port", "9000", "gui"]),
            "a removed option is an error"
        );
        assert!(!opens(&["--json", "status"]));
        assert!(!opens(&["native-host", "install"]));
        assert!(!opens(&["clipboard-helper", "--timeout", "30"]));
    }
}
