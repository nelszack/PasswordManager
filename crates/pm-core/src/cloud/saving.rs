//! Checkpoint saves that run beside the vault owner.
//!
//! Applied cloud changes are visible as soon as their storage commit is
//! durable; the checkpoint that names them is saved on its own thread, so
//! reads do not wait for its flushes. Whatever must not overtake it calls
//! [`wait`]: every storage commit of that vault (so no local edit is ever on
//! disk between an applied change and its checkpoint, which a crash would
//! turn into a needless conflict), the next sync's read of the checkpoint,
//! any other write of it, and its removal.
use super::{Binding, StagedCheckpoint, binding_path};
use std::{
    path::{Path, PathBuf},
    sync::{Condvar, Mutex, MutexGuard, PoisonError, mpsc},
};
use tokio::sync::oneshot;

/// The checkpoint files being saved. Keyed by that file, not by unlock
/// session: a vault locked and unlocked meanwhile waits too. Callers name a
/// vault by its sync path or its `.enc` file; both have one checkpoint.
static SAVING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static SAVED: Condvar = Condvar::new();

fn saving() -> MutexGuard<'static, Vec<PathBuf>> {
    SAVING.lock().unwrap_or_else(PoisonError::into_inner)
}
fn wait_while(busy: impl Fn(&[PathBuf]) -> bool) -> MutexGuard<'static, Vec<PathBuf>> {
    SAVED
        .wait_while(saving(), |paths| busy(paths))
        .unwrap_or_else(PoisonError::into_inner)
}

/// Waits until this process is not saving the checkpoint of `vault`. At most
/// a few disk flushes; returns at once otherwise.
pub(crate) fn wait(vault: &Path) {
    let checkpoint = binding_path(vault);
    drop(wait_while(|paths| paths.contains(&checkpoint)));
}

/// Waits for every checkpoint being saved, so that a process about to exit
/// does not cut one off (the next sync would download the whole vault).
pub fn finish_saves() {
    drop(wait_while(|paths| !paths.is_empty()));
}

/// Marks a vault's checkpoint as being saved until dropped, however the
/// save ends.
struct Saving(PathBuf);
impl Saving {
    fn begin(vault: &Path) -> Self {
        let checkpoint = binding_path(vault);
        let mut paths = wait_while(|paths| paths.contains(&checkpoint));
        paths.push(checkpoint.clone());
        Self(checkpoint)
    }
}
impl Drop for Saving {
    fn drop(&mut self) {
        saving().retain(|path| *path != self.0);
        SAVED.notify_all();
    }
}

/// Starts saving checkpoint `state` of the vault at sync path `vault`, with
/// `base` as its sync base, and returns where the result arrives. Called by
/// the vault owner right after the commit that `state` names, before it lets
/// go of the vault. The save completes even if nobody waits for it.
pub(crate) fn start(
    vault: PathBuf,
    state: Binding,
    base: Option<Vec<u8>>,
) -> oneshot::Receiver<Result<(), String>> {
    let guard = Saving::begin(&vault);
    let (done, result) = oneshot::channel();
    let save = move || {
        let saved = StagedCheckpoint::new(&vault, &state, base.as_deref()).and_then(|staged| {
            staged.flush()?;
            staged.install()
        });
        drop(guard);
        let _ = done.send(saved);
    };
    // The job goes through a channel, so that it is still here to run if no
    // thread can start.
    let (give, take) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
    let thread = std::thread::Builder::new()
        .name("pm-checkpoint".into())
        .spawn(move || {
            if let Ok(save) = take.recv() {
                save();
            }
        });
    match thread {
        Ok(_) => {
            if let Err(mpsc::SendError(save)) = give.send(Box::new(save)) {
                save();
            }
        }
        Err(_) => save(),
    }
    result
}
