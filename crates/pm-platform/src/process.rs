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
//! - Windows: no Windows Error Reporting dialog or heap in any report, and an
//!   unhandled exception or panic terminates the process at once instead of
//!   handing it to the error-reporting service.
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

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::System::{
        Diagnostics::Debug::{
            EXCEPTION_POINTERS, GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
            SetErrorMode, SetUnhandledExceptionFilter,
        },
        ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerSetFlags},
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
