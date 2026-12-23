//! Keep a desktop process's memory (decrypted items, vault and session keys)
//! out of crash dumps and away from other processes running as the same user.
//!
//! `pm` calls [`harden`] first thing in `main`, so the daemon (`pm run`), the
//! desktop app, the browser's native-messaging host, the clipboard helper and
//! every CLI command that prompts for or prints a secret are covered alike.
//!
//! - Linux: `PR_SET_DUMPABLE` 0 (no core dumps, and same-user processes can
//!   no longer `ptrace` it or read `/proc/<pid>/mem`, `environ` or `maps`) and
//!   a zero core-size limit, which systemd-coredump also honours.
//! - macOS: a zero core-size limit and, in release builds, `PT_DENY_ATTACH`.
//! - Windows: the executable is excluded from Windows Error Reporting for the
//!   current user (`WerAddExcludedApplication`), which also covers fail-fast
//!   crashes that bypass exception filters; reports that are still made carry
//!   no heap and show no dialog; and an unhandled exception or panic
//!   terminates the process at once instead of handing it to the service.
//!   The exclusion fails closed: `pm` refuses to start unless it registered
//!   or an existing HKCU or HKLM exclusion already covers the executable. It
//!   persists in the user's registry and applies to any program named like
//!   this one (`pm.exe`) that the user runs.
//!   `LocalDumps` (`HKLM`/`HKCU\Software\Microsoft\Windows\Windows Error
//!   Reporting\LocalDumps`) is administrator policy that `pm` does not
//!   change; leave it unset for `pm.exe` on machines that hold a vault.
//!
//! Debug builds skip all of it when [`DEVELOPER_OPT_OUT`] is `1`, so debuggers,
//! `strace` and core dumps keep working during development. Release builds
//! ignore the variable.

/// Environment variable that disables hardening in debug builds only.
pub const DEVELOPER_OPT_OUT: &str = "PM_DEV_ALLOW_DEBUGGING";

/// Whether [`harden`] applied the protections or a debug build skipped them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hardening {
    Applied,
    SkippedForDevelopment,
}

/// Apply this platform's protections to the current process. An error means a
/// protection could not be applied; callers should refuse to continue.
pub fn harden() -> std::io::Result<Hardening> {
    if cfg!(debug_assertions)
        && std::env::var_os(DEVELOPER_OPT_OUT).is_some_and(|value| value == "1")
    {
        return Ok(Hardening::SkippedForDevelopment);
    }
    platform::harden()?;
    Ok(Hardening::Applied)
}

/// Where Windows Error Reporting keeps excluded executables, under HKCU (what
/// `pm` registers) or HKLM (machine policy).
#[cfg_attr(not(windows), allow(dead_code))]
const EXCLUDED_APPLICATIONS: &str =
    r"Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications";

/// The Windows exclusion fails closed: continue only when registering it
/// succeeded or an existing exclusion already covers this executable name.
/// Otherwise a fail-fast crash, which skips the exception filter and panic
/// hook, could still be reported with stack memory that may hold keys.
#[cfg_attr(not(windows), allow(dead_code))]
fn require_exclusion(
    name: &str,
    registered: Result<(), String>,
    already_excluded: impl FnOnce() -> bool,
) -> std::io::Result<()> {
    match registered {
        Ok(()) => Ok(()),
        Err(_) if already_excluded() => Ok(()),
        Err(error) => Err(std::io::Error::other(format!(
            "could not exclude {name} from Windows Error Reporting ({error}), and no existing \
             exclusion covers it, so a crash could be reported with memory contents. Allow \
             writes to HKCU\\{EXCLUDED_APPLICATIONS}, or add a DWORD value named {name} set \
             to 1 there or under HKLM"
        ))),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn no_core_dumps() -> std::io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
mod platform {
    pub(super) fn harden() -> std::io::Result<()> {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        super::no_core_dumps()?;
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod platform {
    pub(super) fn harden() -> std::io::Result<()> {
        super::no_core_dumps()?;
        #[cfg(not(debug_assertions))]
        {
            // Refuses later debugger attachment (the process exits instead).
            // SAFETY: PT_DENY_ATTACH takes no address or data and affects only
            // the calling process.
            if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// Windows specifics, public for the hardening test.
#[cfg(windows)]
pub mod platform {
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{
            EXCEPTION_POINTERS, GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
            SetErrorMode, SetUnhandledExceptionFilter,
        },
        ErrorReporting::{
            WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerAddExcludedApplication,
            WerSetFlags,
        },
        Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW},
        Threading::{GetCurrentProcess, TerminateProcess},
    };

    /// Exit status of a process ended by a panic or an unhandled exception.
    const CRASHED: u32 = 101;

    fn terminate() -> ! {
        // SAFETY: the pseudo-handle for the current process is always valid.
        unsafe { TerminateProcess(GetCurrentProcess(), CRASHED) };
        std::process::abort()
    }

    unsafe extern "system" fn unhandled(_: *const EXCEPTION_POINTERS) -> i32 {
        terminate()
    }

    /// The name Windows Error Reporting excludes: the executable's file name,
    /// which is how it matches crashing processes.
    pub fn excluded_name() -> std::io::Result<std::ffi::OsString> {
        std::env::current_exe()?
            .file_name()
            .map(ToOwned::to_owned)
            .ok_or_else(|| std::io::Error::other("the executable path has no file name"))
    }

    /// Exclude this executable from error reporting for the current user
    /// (`HKCU\...\Windows Error Reporting\ExcludedApplications`). Unlike the
    /// in-process settings it also covers fail-fast crashes (`__fastfail`,
    /// some out-of-memory and abort paths), which skip exception filters.
    /// The registration persists in the user's registry and applies to every
    /// program of that file name the user runs.
    fn exclude_from_reporting() -> std::io::Result<()> {
        let name = excluded_name()?;
        let wide = wide(&name);
        let register = || {
            // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
            let status = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
            if status < 0 {
                return Err(std::io::Error::from_raw_os_error(status).to_string());
            }
            Ok(())
        };
        let already_excluded = || {
            [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE]
                .into_iter()
                .any(|hive| excluded_in(hive, &wide))
        };
        super::require_exclusion(&name.to_string_lossy(), register(), already_excluded)
    }

    fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        text.encode_wide().chain([0]).collect()
    }

    /// Whether `hive`'s ExcludedApplications has a non-zero DWORD for `name`.
    fn excluded_in(hive: HKEY, name: &[u16]) -> bool {
        let key = wide(super::EXCLUDED_APPLICATIONS.as_ref());
        let (mut value, mut size) = (0u32, 4u32);
        // SAFETY: both strings are NUL-terminated and the output buffers
        // outlive the call.
        let status = unsafe {
            RegGetValueW(
                hive,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&raw mut value).cast(),
                &mut size,
            )
        };
        status == 0 && value != 0
    }

    pub(super) fn harden() -> std::io::Result<()> {
        // SAFETY: these calls change process-wide error-reporting settings
        // only and take no pointers.
        unsafe {
            SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
            let status = WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI);
            if status < 0 {
                return Err(std::io::Error::from_raw_os_error(status));
            }
            SetUnhandledExceptionFilter(Some(unhandled));
        }
        exclude_from_reporting()?;
        // A panic aborts, and a Windows abort is a fail-fast report to Windows
        // Error Reporting. Print the message, then end the process directly.
        let report = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            report(info);
            terminate();
        }));
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    pub(super) fn harden() -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reporting_exclusion_fails_closed() {
        let failed = || Err("access denied".to_string());
        assert!(require_exclusion("pm.exe", Ok(()), || unreachable!()).is_ok());
        // Registration failed, but policy or an earlier run already excludes it.
        assert!(require_exclusion("pm.exe", failed(), || true).is_ok());
        let error = require_exclusion("pm.exe", failed(), || false).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("access denied"), "{message}");
        assert!(message.contains("ExcludedApplications"), "{message}");
        assert!(message.contains("pm.exe"), "{message}");
    }
}
