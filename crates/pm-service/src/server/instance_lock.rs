use crate::file::{SERVER_LOCK_FILE, set_private_perms};
use std::{
    fs::{File, OpenOptions, TryLockError},
    path::Path,
    time::{Duration, Instant},
};

pub(super) const OWNED: &str = "A password manager server already owns this data directory. Stop it before starting another server for it.";

#[cfg(test)]
pub(super) fn acquire_server_lock(directory: &Path) -> Result<File, String> {
    try_acquire(directory)?.ok_or_else(|| OWNED.into())
}

/// How long a starting server waits for a stopping one to finish.
pub(super) const STOPPING_SERVER_WAIT: Duration = Duration::from_secs(10);

/// [`acquire_server_lock`] for a server about to start. A server told to stop
/// closes its endpoint and replies at once, then finishes its shutdown work
/// while it still owns the directory, so a start right after a stop waits up
/// to `wait` while the owner no longer `answers`. `Ok(None)`: the owner
/// answers, so a server is running.
pub(super) fn acquire_server_lock_after_stop(
    directory: &Path,
    wait: Duration,
    mut answers: impl FnMut() -> bool,
) -> Result<Option<File>, String> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(lock) = try_acquire(directory)? {
            return Ok(Some(lock));
        }
        if answers() {
            return Ok(None);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "A password manager server still owns this data directory {} seconds after it stopped answering. Stop it before starting another server for it.",
                wait.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// The directory's lock, or `None` while another process holds it.
fn try_acquire(directory: &Path) -> Result<Option<File>, String> {
    let path = directory.join(SERVER_LOCK_FILE);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&path)
        .map_err(|error| format!("could not open server lock: {error}"))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(error)) => {
            return Err(format!("could not lock server data directory: {error}"));
        }
    }
    set_private_perms(&path).map_err(|error| format!("could not protect server lock: {error}"))?;
    // Keep this file in place. Unlinking it would let another process lock a
    // different inode while the current server still owns the original lock.
    // Closing the handle releases ownership, including after a process crash.
    Ok(Some(file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_ownership_is_exclusive_and_released_on_drop() {
        let directory = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let first = acquire_server_lock(directory.path()).unwrap();
        let error = acquire_server_lock(directory.path()).unwrap_err();
        assert!(error.contains("already owns this data directory"));
        let _independent = acquire_server_lock(other.path()).unwrap();
        drop(first);
        let _restarted = acquire_server_lock(directory.path()).unwrap();
    }
}
