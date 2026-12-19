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
//!   `LocalDumps` (`HKLM`/`HKCU\Software\Microsoft\Windows\Windows Error
//!   Reporting\LocalDumps`) is administrator policy that `pm` does not
//!   change; leave it unset for `pm.exe` on machines that hold a vault.
//!
//! Debug builds skip all of it when [`DEVELOPER_OPT_OUT`] is `1`, so debuggers,
//! `strace` and core dumps keep working during development. Release builds
//! ignore the variable.

/// Environment variable that disables hardening in debug builds only.
pub const DEVELOPER_OPT_OUT: &str = "PM_DEV_ALLOW_DEBUGGING";

/// What [`harden`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hardening {
    Applied,
    /// Every in-process protection applied, but a best-effort one outside the
    /// process (the Windows Error Reporting exclusion) did not; the message
    /// says which. Callers should warn and continue.
    Degraded(String),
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
    Ok(match platform::harden()? {
        None => Hardening::Applied,
        Some(warning) => Hardening::Degraded(warning),
    })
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
    pub(super) fn harden() -> std::io::Result<Option<String>> {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        super::no_core_dumps()?;
        set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    pub(super) fn harden() -> std::io::Result<Option<String>> {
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
        Ok(None)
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
    fn exclude_from_reporting() -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt;
        let name = excluded_name().map_err(|error| error.to_string())?;
        let wide: Vec<u16> = name.encode_wide().chain([0]).collect();
        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
        let status = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
        if status < 0 {
            return Err(std::io::Error::from_raw_os_error(status).to_string());
        }
        Ok(())
    }

    pub(super) fn harden() -> std::io::Result<Option<String>> {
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
        let warning = exclude_from_reporting().err().map(|error| {
            format!(
                "could not exclude this program from Windows Error Reporting ({error}); a \
                 fail-fast crash may still be reported"
            )
        });
        // A panic aborts, and a Windows abort is a fail-fast report to Windows
        // Error Reporting. Print the message, then end the process directly.
        let report = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            report(info);
            terminate();
        }));
        Ok(warning)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    pub(super) fn harden() -> std::io::Result<Option<String>> {
        Ok(None)
    }
}
