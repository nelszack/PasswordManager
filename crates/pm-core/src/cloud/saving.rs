//! Checkpoints of received changes, saved after the changes are visible.
//!
//! The storage commit that applies cloud changes records which cloud version
//! it applied, so a checkpoint that a crash loses can be restored from it
//! ([`crate::cloud::engine`]). Nothing has to wait for that checkpoint then:
//! it is kept here, where this process reads it ([`checkpoint`]), and saved
//! with its base a moment later, so its flushes do not compete with an edit
//! made right after the changes appeared. A checkpoint written before that
//! supersedes the held one ([`supersede`]); an upload then never waits for a
//! base that its reply replaces.
//!
//! The disk decides: once another process changes or removes the checkpoint
//! there, the held one no longer counts ([`Checkpoint::continues`]) and is
//! not saved ([`StagedCheckpoint::install_over`]).
//!
//! At most one checkpoint of a vault is held: the next received changes
//! save it first ([`flush`]), because the step that their commit records
//! must start at the version on disk.
use super::{Binding, StagedCheckpoint, binding_path, saved_binding};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// How long a checkpoint is held before it is saved. A crash meanwhile costs
/// the sync base, so the next upload is one full snapshot.
#[cfg(not(test))]
const DELAY: Duration = Duration::from_millis(500);

/// A checkpoint that is not on disk yet.
struct Held {
    /// Distinguishes it from a later one of the same vault.
    id: u64,
    vault: PathBuf,
    /// The checkpoint file, which names the vault: callers pass its sync
    /// path or its `.enc` file, and both have one checkpoint.
    file: PathBuf,
    state: Binding,
    /// Shared: it can be large, and reading the checkpoint must not copy it.
    base: Option<Arc<Vec<u8>>>,
    /// The checkpoint on disk that `state` replaces.
    replaces: Option<Binding>,
    /// Being written, without the lock.
    saving: bool,
}

static HELD: Mutex<(u64, Vec<Held>)> = Mutex::new((0, Vec::new()));
static CHANGED: Condvar = Condvar::new();

type Registry = MutexGuard<'static, (u64, Vec<Held>)>;

fn held() -> Registry {
    HELD.lock().unwrap_or_else(PoisonError::into_inner)
}
fn position(held: &Registry, file: &Path) -> Option<usize> {
    held.1.iter().position(|held| held.file == file)
}

/// What is held for a vault, as [`checkpoint`] found it.
pub(super) struct Checkpoint {
    pub state: Binding,
    pub base: Option<Arc<Vec<u8>>>,
    pub replaces: Option<Binding>,
}
impl Checkpoint {
    /// Whether `saved`, the checkpoint on disk, is still the one this
    /// replaces, or already this one. Otherwise another process saved a
    /// newer one (or removed it), and this one no longer counts.
    pub fn continues(&self, saved: &Option<Binding>) -> bool {
        self.replaces == *saved || Some(&self.state) == saved.as_ref()
    }
}

/// The held checkpoint of `vault`. It counts only while the disk still has
/// the one it replaces.
pub(super) fn checkpoint(vault: &Path) -> Option<Checkpoint> {
    let (held, file) = (held(), binding_path(vault));
    position(&held, &file).map(|at| {
        let held = &held.1[at];
        Checkpoint {
            state: held.state.clone(),
            base: held.base.clone(),
            replaces: held.replaces.clone(),
        }
    })
}

/// Forgets the held checkpoint of `vault`, for a caller that replaces or
/// removes the one on disk and its base. Waits for a save that has begun, so
/// that it cannot overwrite what the caller does next.
pub(super) fn discard(vault: &Path) {
    let file = binding_path(vault);
    let mut held = held();
    while let Some(at) = position(&held, &file) {
        if !held.1[at].saving {
            held.1.remove(at);
            CHANGED.notify_all();
            return;
        }
        held = CHANGED.wait(held).unwrap_or_else(PoisonError::into_inner);
    }
}

/// Runs `write`, which saves checkpoint `state` of `vault`. It replaces a
/// held checkpoint, whose base stays held: `state` continues it, or the base
/// no longer belongs to the checkpoint and is ignored.
pub(super) fn supersede(
    vault: &Path,
    state: &Binding,
    write: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if checkpoint(vault)
        .is_some_and(|held| !saved_binding(vault).is_ok_and(|saved| held.continues(&saved)))
    {
        discard(vault);
    }
    let file = binding_path(vault);
    let mut held = held();
    let id = loop {
        let Some(at) = position(&held, &file) else {
            drop(held);
            return write();
        };
        let entry = &mut held.1[at];
        if !entry.saving {
            entry.saving = true;
            entry.state = state.clone();
            break entry.id;
        }
        held = CHANGED.wait(held).unwrap_or_else(PoisonError::into_inner);
    };
    drop(held);
    // Dropped if the write fails or panics: the disk then decides.
    let saving = Saving(id);
    write()?;
    std::mem::forget(saving);
    if let Some(entry) = self::held().1.iter_mut().find(|held| held.id == id) {
        entry.replaces = Some(state.clone());
        entry.saving = false;
    }
    CHANGED.notify_all();
    Ok(())
}

/// Saves the held checkpoint of `vault` now, if there is one, or waits until
/// it is saved.
pub(crate) fn flush(vault: &Path) -> Result<(), String> {
    let file = binding_path(vault);
    let mut held = held();
    while let Some(at) = position(&held, &file) {
        if !held.1[at].saving {
            return save(held, at);
        }
        held = CHANGED.wait(held).unwrap_or_else(PoisonError::into_inner);
    }
    Ok(())
}

/// Saves every held checkpoint, for a process about to exit.
pub fn finish_saves() {
    loop {
        let Some(vault) = held().1.first().map(|held| held.vault.clone()) else {
            return;
        };
        let _ = flush(&vault);
    }
}

/// Removes the checkpoint being saved from the registry, however that ends.
struct Saving(u64);
impl Drop for Saving {
    fn drop(&mut self) {
        held().1.retain(|held| held.id != self.0);
        CHANGED.notify_all();
    }
}

/// Saves the checkpoint `at` while others can still read it.
fn save(mut held: Registry, at: usize) -> Result<(), String> {
    let entry = &mut held.1[at];
    entry.saving = true;
    let _saving = Saving(entry.id);
    let (vault, state, base) = (entry.vault.clone(), entry.state.clone(), entry.base.clone());
    let replaces = entry.replaces.clone();
    drop(held);
    let base = base.as_ref().map(|base| base.as_slice());
    let staged = StagedCheckpoint::new(&vault, &state, base)?;
    staged.flush()?;
    staged.install_over(&replaces)
}

/// Holds checkpoint `state` with its `base` for the vault at sync path
/// `vault` and saves them shortly. Called by the vault owner right after the
/// commit that recorded this step from `replaces`, the checkpoint on disk.
pub(crate) fn hold(vault: &Path, state: Binding, base: Option<Vec<u8>>, replaces: Option<Binding>) {
    #[cfg(not(test))]
    let delay = DELAY;
    #[cfg(test)]
    let delay = super::test_faults::save_delay(vault).unwrap_or(Duration::ZERO);
    let file = binding_path(vault);
    let id = {
        let mut held = held();
        held.0 += 1;
        let id = held.0;
        held.1.retain(|held| held.file != file);
        held.1.push(Held {
            id,
            vault: vault.to_owned(),
            file,
            state,
            base: base.map(Arc::new),
            replaces,
            saving: false,
        });
        id
    };
    // A failed save loses nothing: the step is recorded in storage.
    if delay.is_zero()
        || std::thread::Builder::new()
            .name("pm-checkpoint".into())
            .spawn(move || save_later(id, delay))
            .is_err()
    {
        let _ = flush(vault);
    }
}

fn save_later(id: u64, delay: Duration) {
    let due = Instant::now() + delay;
    let mut held = held();
    loop {
        // Gone once it is saved, discarded or replaced.
        let Some(at) = held.1.iter().position(|held| held.id == id) else {
            return;
        };
        if held.1[at].saving {
            held = CHANGED.wait(held).unwrap_or_else(PoisonError::into_inner);
            continue;
        }
        let left = due.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let _ = save(held, at);
            return;
        }
        held = CHANGED
            .wait_timeout(held, left)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}
