//! Runs in its own test binary: hardening changes the whole process.

#[test]
fn hardening_keeps_secrets_out_of_dumps_and_other_processes() {
    // SAFETY: this binary's only test; no other thread reads the environment.
    unsafe { std::env::remove_var(pm_platform::process::DEVELOPER_OPT_OUT) };
    assert_eq!(
        pm_platform::process::harden().unwrap(),
        pm_platform::process::Hardening::Applied
    );
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};
        assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        // Same-user tools see the process's /proc entries as root's.
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata("/proc/self/mem").unwrap().uid(), 0);
    }
    #[cfg(target_os = "macos")]
    {
        let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::{
            Diagnostics::Debug::{GetErrorMode, SEM_NOGPFAULTERRORBOX},
            ErrorReporting::{
                WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags, WerRemoveExcludedApplication,
            },
            Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW},
            Threading::GetCurrentProcess,
        };
        let wide = |text: &std::ffi::OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
        let mut flags = 0;
        // SAFETY: `flags` outlives the call; the process pseudo-handle is valid.
        unsafe {
            assert_ne!(GetErrorMode() & SEM_NOGPFAULTERRORBOX, 0);
            assert_eq!(WerGetFlags(GetCurrentProcess(), &mut flags), 0);
        }
        assert_ne!(flags & WER_FAULT_REPORTING_FLAG_NOHEAP, 0);
        // The per-user exclusion, which also covers fail-fast crashes.
        let name = wide(&pm_platform::process::platform::excluded_name().unwrap());
        let key = wide(
            r"Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications".as_ref(),
        );
        let (mut excluded, mut size) = (0u32, 4u32);
        // SAFETY: the strings are NUL-terminated and the output buffers live
        // across the calls.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&raw mut excluded).cast(),
                &mut size,
            )
        };
        // Don't leave this test binary's name behind in the user's registry.
        // SAFETY: `name` is NUL-terminated and outlives the call.
        unsafe { WerRemoveExcludedApplication(name.as_ptr(), 0) };
        assert_eq!(status, 0, "exclusion not registered");
        assert_eq!(excluded, 1);
    }
}
