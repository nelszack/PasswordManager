use arboard::Clipboard;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::{OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

trait ClipboardAccess {
    fn set_text(&mut self, secret: &str) -> Result<(), String>;
    fn get_text(&mut self) -> Result<String, String>;
    fn clear(&mut self) -> Result<(), String>;
}

impl ClipboardAccess for Clipboard {
    fn set_text(&mut self, secret: &str) -> Result<(), String> {
        Clipboard::set_text(self, secret).map_err(|error| error.to_string())
    }
    fn get_text(&mut self) -> Result<String, String> {
        Clipboard::get_text(self).map_err(|error| error.to_string())
    }
    fn clear(&mut self) -> Result<(), String> {
        Clipboard::clear(self).map_err(|error| error.to_string())
    }
}

fn clear_if_unchanged(clipboard: &mut impl ClipboardAccess, secret: &str) -> Result<bool, String> {
    let current = Zeroizing::new(clipboard.get_text()?);
    if current.as_str() != secret {
        return Ok(false);
    }
    clipboard.clear()?;
    Ok(true)
}

struct PendingCopy {
    secret: Zeroizing<String>,
    deadline: Instant,
}

#[derive(Default)]
struct ClipboardState {
    pending: Option<PendingCopy>,
}

impl ClipboardState {
    fn copy(
        &mut self,
        clipboard: &mut impl ClipboardAccess,
        secret: Zeroizing<String>,
        timeout: u8,
        now: Instant,
    ) -> Result<(), String> {
        if timeout == 0 {
            return Ok(());
        }
        clipboard.set_text(&secret)?;
        self.pending = Some(PendingCopy {
            secret,
            deadline: now + Duration::from_secs(timeout.into()),
        });
        Ok(())
    }

    fn clear(&mut self, clipboard: &mut impl ClipboardAccess) -> Result<(), String> {
        if let Some(pending) = self.pending.as_ref() {
            clear_if_unchanged(clipboard, &pending.secret)?;
        }
        self.pending.take();
        Ok(())
    }

    /// How long to wait for the next command before cleanup is due; `None`
    /// when nothing is pending, so the manager sleeps until a command arrives.
    fn wait(&self, now: Instant) -> Option<Duration> {
        self.pending.as_ref().map(|pending| {
            pending
                .deadline
                .saturating_duration_since(now)
                .max(Duration::from_millis(100))
        })
    }

    fn expire(&mut self, clipboard: &mut impl ClipboardAccess, now: Instant) -> Result<(), String> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.deadline <= now)
        {
            self.clear(clipboard)?;
        }
        Ok(())
    }
}

type Reply = mpsc::SyncSender<Result<(), String>>;
enum ClipboardCommand {
    Copy(Zeroizing<String>, u8, Reply),
    Clear(Reply),
}

static MANAGER: OnceLock<Result<mpsc::Sender<ClipboardCommand>, String>> = OnceLock::new();

fn manager() -> Result<&'static mpsc::Sender<ClipboardCommand>, String> {
    MANAGER
        .get_or_init(|| {
            let (sender, receiver) = mpsc::channel();
            thread::Builder::new()
                .name("pm-clipboard".into())
                .spawn(move || {
                    let mut clipboard: Option<Clipboard> = None;
                    let mut state = ClipboardState::default();
                    loop {
                        let command = match state.wait(Instant::now()) {
                            Some(wait) => receiver.recv_timeout(wait),
                            None => receiver
                                .recv()
                                .map_err(|_| mpsc::RecvTimeoutError::Disconnected),
                        };
                        match command {
                            Ok(ClipboardCommand::Copy(secret, timeout, reply)) => {
                                let result = (|| {
                                    if clipboard.is_none() {
                                        clipboard = Some(
                                            Clipboard::new().map_err(|error| error.to_string())?,
                                        );
                                    }
                                    state.copy(
                                        clipboard.as_mut().unwrap(),
                                        secret,
                                        timeout,
                                        Instant::now(),
                                    )
                                })();
                                let _ = reply.send(result);
                            }
                            Ok(ClipboardCommand::Clear(reply)) => {
                                let result = match clipboard.as_mut() {
                                    Some(clipboard) => state.clear(clipboard),
                                    None => Ok(()),
                                };
                                if result.is_err()
                                    && let Some(pending) = state.pending.as_mut()
                                {
                                    pending.deadline = Instant::now() + Duration::from_secs(1);
                                }
                                let _ = reply.send(result);
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                if let Some(clipboard) = clipboard.as_mut()
                                    && let Err(error) = state.expire(clipboard, Instant::now())
                                {
                                    eprintln!("Warning: clipboard cleanup failed: {error}");
                                    // Retain ownership for a retry without spinning or flooding logs.
                                    if let Some(pending) = state.pending.as_mut() {
                                        pending.deadline = Instant::now() + Duration::from_secs(1);
                                    }
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                if let Some(clipboard) = clipboard.as_mut() {
                                    let _ = state.clear(clipboard);
                                }
                                break;
                            }
                        }
                    }
                })
                .map_err(|error| format!("could not start clipboard manager: {error}"))?;
            Ok(sender)
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// A short, readable reason for a clipboard failure. Backend errors such as
/// "X11 server connection timed out" mean there is no graphical session here.
pub fn describe_error(error: &str) -> String {
    let lower = error.to_lowercase();
    if ["x11", "wayland", "display", "no clipboard"]
        .iter()
        .any(|word| lower.contains(word))
    {
        "no clipboard is available here (no graphical session)".into()
    } else {
        error.to_owned()
    }
}

pub fn copy_in_background(secret: String, timeout: u8) {
    if let Err(error) = try_copy_in_background(secret, timeout) {
        eprintln!("Warning: could not copy secret: {error}");
    }
}

pub fn try_copy_in_background(secret: String, timeout: u8) -> Result<(), String> {
    let secret = Zeroizing::new(secret);
    if timeout == 0 {
        return Ok(());
    }
    let (reply, response) = mpsc::sync_channel(1);
    manager()?
        .send(ClipboardCommand::Copy(secret, timeout, reply))
        .map_err(|_| "clipboard manager stopped".to_string())?;
    response
        .recv()
        .map_err(|_| "clipboard manager stopped".to_string())?
}

/// A lock waits for queued copies and cleanup, but never for their countdown.
pub fn clear_owned() -> Result<(), String> {
    let Some(manager) = MANAGER.get() else {
        return Ok(());
    };
    let manager = manager.as_ref().map_err(Clone::clone)?;
    let (reply, response) = mpsc::sync_channel(1);
    manager
        .send(ClipboardCommand::Clear(reply))
        .map_err(|_| "clipboard manager stopped".to_string())?;
    response
        .recv()
        .map_err(|_| "clipboard manager stopped".to_string())?
}

/// A short-lived CLI cannot keep a thread alive after exit. A detached helper
/// owns its clipboard until expiration; the secret travels through stdin only.
pub fn copy_with_timeout(secret: &str, timeout: u8) -> Result<(), String> {
    if timeout == 0 {
        return Ok(());
    }
    if secret.len() > 1024 * 1024 {
        return Err("clipboard secret exceeds the 1 MiB limit".into());
    }
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let mut command = Command::new(executable);
    command
        .args(["clipboard-helper", "--timeout", &timeout.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(crate::file::WINDOWS_CREATE_NO_WINDOW);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("could not start clipboard owner: {error}"))?;
    let result = (|| {
        let mut stdin = child
            .stdin
            .take()
            .ok_or("clipboard owner stdin unavailable")?;
        stdin
            .write_all(secret.as_bytes())
            .map_err(|error| error.to_string())?;
        drop(stdin);
        let mut stdout = child
            .stdout
            .take()
            .ok_or("clipboard owner stdout unavailable")?;
        let mut ready = [0u8; 1];
        stdout
            .read_exact(&mut ready)
            .map_err(|error| format!("clipboard owner failed to start: {error}"))?;
        if ready[0] != 1 {
            let mut error = String::new();
            stdout
                .take(4096)
                .read_to_string(&mut error)
                .map_err(|error| error.to_string())?;
            return Err(error);
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    } else {
        // Reap while the caller lives; after CLI exit the OS adopts the helper.
        thread::spawn(move || {
            let _ = child.wait();
        });
    }
    result
}

pub fn run_helper(timeout: u8) -> Result<(), String> {
    let result = (|| {
        let mut secret = Zeroizing::new(String::new());
        std::io::stdin()
            .take(1024 * 1024 + 1)
            .read_to_string(&mut secret)
            .map_err(|error| error.to_string())?;
        if secret.len() > 1024 * 1024 {
            return Err("clipboard secret exceeds the 1 MiB limit".into());
        }
        let mut clipboard =
            Clipboard::new().map_err(|error| format!("clipboard unavailable: {error}"))?;
        let mut state = ClipboardState::default();
        state.copy(&mut clipboard, secret, timeout, Instant::now())?;
        std::io::stdout()
            .write_all(&[1])
            .and_then(|_| std::io::stdout().flush())
            .map_err(|error| error.to_string())?;
        thread::sleep(Duration::from_secs(timeout.into()));
        state.clear(&mut clipboard)
    })();
    if let Err(error) = &result {
        let _ = std::io::stdout().write_all(&[0]);
        let _ = std::io::stdout().write_all(error.as_bytes());
    }
    result
}

#[cfg(test)]
mod test {
    use super::*;

    #[derive(Default)]
    struct FakeClipboard {
        value: Option<String>,
        fail_reads: bool,
    }

    impl ClipboardAccess for FakeClipboard {
        fn set_text(&mut self, secret: &str) -> Result<(), String> {
            self.value = Some(secret.to_owned());
            Ok(())
        }
        fn get_text(&mut self) -> Result<String, String> {
            if self.fail_reads {
                Err("unavailable".into())
            } else {
                self.value.clone().ok_or_else(|| "empty".into())
            }
        }

        fn clear(&mut self) -> Result<(), String> {
            self.value = None;
            Ok(())
        }
    }

    #[test]
    fn the_manager_waits_for_cleanup_only_while_a_copy_is_pending() {
        let start = Instant::now();
        let mut clipboard = FakeClipboard::default();
        let mut state = ClipboardState::default();
        assert_eq!(state.wait(start), None, "idle: block until a command");
        state
            .copy(&mut clipboard, Zeroizing::new("secret".into()), 5, start)
            .unwrap();
        assert_eq!(state.wait(start), Some(Duration::from_secs(5)));
        assert_eq!(
            state.wait(start + Duration::from_secs(9)),
            Some(Duration::from_millis(100)),
            "an overdue cleanup retries without spinning"
        );
        state.clear(&mut clipboard).unwrap();
        assert_eq!(state.wait(start), None);
    }

    #[test]
    fn zero_timeout_disables_copying_without_starting_an_owner() {
        assert!(copy_with_timeout("secret", 0).is_ok());
    }

    #[test]
    fn repeated_copies_replace_the_secret_and_reset_the_deadline() {
        let start = Instant::now();
        let mut clipboard = FakeClipboard::default();
        let mut state = ClipboardState::default();
        state
            .copy(&mut clipboard, Zeroizing::new("first".into()), 5, start)
            .unwrap();
        state
            .copy(
                &mut clipboard,
                Zeroizing::new("second".into()),
                10,
                start + Duration::from_secs(4),
            )
            .unwrap();
        state
            .expire(&mut clipboard, start + Duration::from_secs(5))
            .unwrap();
        assert_eq!(clipboard.value.as_deref(), Some("second"));
        state
            .expire(&mut clipboard, start + Duration::from_secs(14))
            .unwrap();
        assert!(clipboard.value.is_none());
        assert!(state.pending.is_none());
    }

    #[test]
    fn lock_clears_owned_secrets_immediately_and_preserves_user_replacements() {
        let mut clipboard = FakeClipboard::default();
        let mut state = ClipboardState::default();
        for replaced in [false, true] {
            state
                .copy(
                    &mut clipboard,
                    Zeroizing::new("secret".into()),
                    255,
                    Instant::now(),
                )
                .unwrap();
            if replaced {
                clipboard.value = Some("user text".into());
            }
            state.clear(&mut clipboard).unwrap();
            assert_eq!(
                clipboard.value.as_deref(),
                if replaced { Some("user text") } else { None }
            );
            assert!(state.pending.is_none());
        }
    }

    #[test]
    fn cleanup_failure_retains_ownership_for_a_retry() {
        let mut clipboard = FakeClipboard::default();
        let mut state = ClipboardState::default();
        state
            .copy(
                &mut clipboard,
                Zeroizing::new("secret".into()),
                1,
                Instant::now(),
            )
            .unwrap();
        clipboard.fail_reads = true;
        assert!(state.clear(&mut clipboard).is_err());
        assert!(state.pending.is_some());
        clipboard.fail_reads = false;
        state.clear(&mut clipboard).unwrap();
        assert!(state.pending.is_none());
        assert!(clipboard.value.is_none());
    }
}
