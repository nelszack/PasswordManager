//! Readiness for a server launched by `pm start`: one bounded record over the
//! child's inherited stdout pipe. `std::process` handles anonymous-pipe
//! inheritance on Unix and Windows, so no extra handle or socket is exposed.
//! The record is not authenticated; `start` confirms readiness with one
//! authenticated status request before reporting success.
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Read, Write};

/// Set only by `start` on the child it spawns.
pub(super) const NOTIFY_ENV: &str = "PM_SERVER_STARTUP_NOTIFY";
const MAX_RECORD: u64 = 16 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Startup {
    Ready { pid: u32 },
    Failed { error: String },
}

/// Write the startup record once, if this process was started by `start`.
pub(super) fn notify(record: Startup) {
    if std::env::var_os(NOTIFY_ENV).is_none() {
        return;
    }
    static NOTIFIED: std::sync::Once = std::sync::Once::new();
    NOTIFIED.call_once(|| {
        {
            let mut out = std::io::stdout().lock();
            let _ = serde_json::to_writer(&mut out, &record);
            let _ = out.write_all(b"\n");
            let _ = out.flush();
        }
        if matches!(record, Startup::Ready { .. }) {
            detach_stdout();
        }
    });
}

/// The launching process stops reading after the record. Point stdout at the
/// null device so a later write by the server, or by a process it spawns,
/// cannot fail on the closed pipe (the previous launch discarded stdout).
fn detach_stdout() {
    #[cfg(unix)]
    if let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null") {
        // Replaces descriptor 1 and closes the pipe's write end.
        let _ = rustix::stdio::dup2_stdout(&null);
    }
    #[cfg(windows)]
    if let Ok(null) = std::fs::OpenOptions::new().write(true).open("NUL") {
        use std::os::windows::io::IntoRawHandle;
        use windows_sys::Win32::{
            Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
            System::Console::{GetStdHandle, STD_OUTPUT_HANDLE, SetStdHandle},
        };
        let null = null.into_raw_handle();
        // SAFETY: `null` is an owned, open handle whose ownership moves to the
        // process standard-output slot. Rust's stdout looks the handle up on
        // every write and holds no copy, so the replaced pipe handle has no
        // other owner and is closed exactly once.
        unsafe {
            let previous = GetStdHandle(STD_OUTPUT_HANDLE);
            if SetStdHandle(STD_OUTPUT_HANDLE, null) == 0 {
                CloseHandle(null);
            } else if !previous.is_null() && previous != INVALID_HANDLE_VALUE {
                CloseHandle(previous);
            }
        }
    }
}

/// Read one complete record, refusing partial or oversized input.
pub(super) fn read(pipe: impl Read) -> Result<Startup, String> {
    let mut line = Vec::new();
    let length = std::io::BufReader::new(pipe.take(MAX_RECORD))
        .read_until(b'\n', &mut line)
        .map_err(|error| format!("could not read server startup signal: {error}"))?;
    if length == 0 || line.last() != Some(&b'\n') {
        return Err("server exited during startup".into());
    }
    serde_json::from_slice(&line).map_err(|error| format!("invalid server startup signal: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_requires_one_bounded_complete_structured_record() {
        assert!(matches!(
            read(&b"{\"state\":\"ready\",\"pid\":42}\n"[..]),
            Ok(Startup::Ready { pid: 42 })
        ));
        assert!(matches!(
            read(&b"{\"state\":\"failed\",\"error\":\"bind failed\"}\n"[..]),
            Ok(Startup::Failed { error }) if error == "bind failed"
        ));
        for bytes in [
            b"".as_slice(),
            b"ready\n",
            b"{\"state\":\"ready\",\"pid\":42}",
            b"{\"state\":\"ready\",\"pid\":42,\"extra\":1}\n",
        ] {
            assert!(read(bytes).is_err());
        }
        let mut oversized = vec![b' '; MAX_RECORD as usize];
        oversized.extend_from_slice(b"{\"state\":\"ready\",\"pid\":42}\n");
        assert!(read(&oversized[..]).is_err());
    }
}
