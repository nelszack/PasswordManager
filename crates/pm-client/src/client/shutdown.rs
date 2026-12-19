//! Wait on an owned Windows process handle, never a PID that can be reused.
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::WaitForSingleObject,
};

pub(super) struct ShutdownWait(OwnedHandle);

impl ShutdownWait {
    /// Called on the verified connection, before sending Kill: the pipe names
    /// the server process, and the handle keeps it identifiable after it exits.
    pub(super) fn capture(connection: &crate::endpoint::LocalStream) -> Result<Self, String> {
        connection
            .server_process()
            .map(Self)
            .map_err(|error| format!("could not open server process for shutdown waiting: {error}"))
    }

    pub(super) fn wait(self) -> Result<(), String> {
        // SAFETY: this owned process handle remains valid throughout the wait.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 10_000) } {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_TIMEOUT => Err(
                "Server accepted shutdown but is still stopping after 10 seconds; process exit has not been confirmed".into(),
            ),
            _ => Err(format!(
                "Server accepted shutdown but process exit could not be verified: {}",
                std::io::Error::last_os_error()
            )),
        }
    }
}
