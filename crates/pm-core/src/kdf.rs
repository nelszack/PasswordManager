//! A process-wide budget for password key derivation.
//!
//! Argon2id is deliberately memory-hard, so unbounded concurrent unlock
//! attempts (several clients, a hostile local caller, or many vault files)
//! could multiply its working memory until the process is killed, which on
//! Android means the whole app. Every derivation is admitted here first: runs
//! share a fixed memory budget, a bounded number may wait for room, and the
//! rest fail fast with [`BUSY`].
use std::{
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

/// Shown when a derivation is refused for lack of budget.
pub(crate) const BUSY: &str = "too many unlock attempts are running; try again shortly";

/// Memory all concurrent derivations may use together. Phones admit one
/// production derivation (64 MiB) at a time; desktops four.
#[cfg(target_os = "android")]
const BUDGET_KIB: u64 = 64 * 1024;
#[cfg(not(target_os = "android"))]
const BUDGET_KIB: u64 = 256 * 1024;
/// Derivations that may wait for room; more are refused at once.
const MAX_WAITING: usize = 4;
/// How long one derivation waits for room before it is refused.
const MAX_WAIT: Duration = Duration::from_secs(30);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Busy;

struct Budget {
    in_use_kib: u64,
    waiting: usize,
    #[cfg(test)]
    peak_kib: u64,
}

pub(crate) struct Executor {
    budget: Mutex<Budget>,
    released: Condvar,
    budget_kib: u64,
    max_waiting: usize,
    max_wait: Duration,
}

impl Executor {
    pub(crate) const fn new(budget_kib: u64, max_waiting: usize, max_wait: Duration) -> Self {
        Self {
            budget: Mutex::new(Budget {
                in_use_kib: 0,
                waiting: 0,
                #[cfg(test)]
                peak_kib: 0,
            }),
            released: Condvar::new(),
            budget_kib,
            max_waiting,
            max_wait,
        }
    }

    /// Run `operation` once `memory_kib` fits the budget. A derivation larger
    /// than the whole budget runs only alone.
    pub(crate) fn run<T>(&self, memory_kib: u32, operation: impl FnOnce() -> T) -> Result<T, Busy> {
        let need = u64::from(memory_kib);
        let fits = |budget: &Budget| {
            budget.in_use_kib == 0 || budget.in_use_kib.saturating_add(need) <= self.budget_kib
        };
        let mut budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        if !fits(&budget) {
            if budget.waiting >= self.max_waiting {
                return Err(Busy);
            }
            budget.waiting += 1;
            let deadline = Instant::now() + self.max_wait;
            while !fits(&budget) {
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    budget.waiting -= 1;
                    return Err(Busy);
                };
                budget = self
                    .released
                    .wait_timeout(budget, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            budget.waiting -= 1;
        }
        budget.in_use_kib += need;
        #[cfg(test)]
        {
            budget.peak_kib = budget.peak_kib.max(budget.in_use_kib);
        }
        drop(budget);
        // Released on every exit, including a panic that unwinds through it.
        struct Permit<'a>(&'a Executor, u64);
        impl Drop for Permit<'_> {
            fn drop(&mut self) {
                let mut budget = self.0.budget.lock().unwrap_or_else(|e| e.into_inner());
                budget.in_use_kib -= self.1;
                drop(budget);
                self.0.released.notify_all();
            }
        }
        let _permit = Permit(self, need);
        Ok(operation())
    }

    #[cfg(test)]
    fn peak_kib(&self) -> u64 {
        self.budget.lock().unwrap().peak_kib
    }
}

static GLOBAL: Executor = Executor::new(BUDGET_KIB, MAX_WAITING, MAX_WAIT);

/// Run one derivation of `memory_kib` under the process-wide budget.
pub(crate) fn run<T>(memory_kib: u32, operation: impl FnOnce() -> T) -> Result<T, Busy> {
    GLOBAL.run(memory_kib, operation)
}

/// Holds the whole process-wide budget and wait queue until dropped, so every
/// derivation is refused at once with [`BUSY`], as when other unlock attempts
/// saturate it. For tests of callers that must report that as retryable.
/// Only in debug builds, so not even a release build that enables the
/// `fixtures` feature by mistake can turn every unlock away.
#[cfg(all(feature = "fixtures", debug_assertions))]
pub struct Saturated(());

#[cfg(all(feature = "fixtures", debug_assertions))]
pub fn saturate_for_tests() -> Saturated {
    let mut budget = GLOBAL.budget.lock().unwrap_or_else(|e| e.into_inner());
    budget.in_use_kib += GLOBAL.budget_kib;
    budget.waiting += GLOBAL.max_waiting;
    Saturated(())
}

#[cfg(all(feature = "fixtures", debug_assertions))]
impl Drop for Saturated {
    fn drop(&mut self) {
        let mut budget = GLOBAL.budget.lock().unwrap_or_else(|e| e.into_inner());
        budget.in_use_kib -= GLOBAL.budget_kib;
        budget.waiting -= GLOBAL.max_waiting;
        drop(budget);
        GLOBAL.released.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn concurrent_derivations_never_exceed_the_memory_budget() {
        // Room for two 64 MiB derivations; eight attempts arrive at once.
        let executor = Arc::new(Executor::new(128 * 1024, 8, Duration::from_secs(10)));
        let live = Arc::new(AtomicU64::new(0));
        let observed = Arc::new(AtomicU64::new(0));
        let start = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (executor, live, observed, start) = (
                    Arc::clone(&executor),
                    Arc::clone(&live),
                    Arc::clone(&observed),
                    Arc::clone(&start),
                );
                std::thread::spawn(move || {
                    start.wait();
                    executor.run(64 * 1024, || {
                        let now = live.fetch_add(64 * 1024, Ordering::SeqCst) + 64 * 1024;
                        observed.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        live.fetch_sub(64 * 1024, Ordering::SeqCst);
                    })
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap().unwrap();
        }
        assert_eq!(observed.load(Ordering::SeqCst), 128 * 1024);
        assert_eq!(executor.peak_kib(), 128 * 1024);
    }

    #[test]
    fn excess_waiters_and_expired_waits_are_refused_and_permits_survive_panics() {
        let executor = Arc::new(Executor::new(64 * 1024, 1, Duration::from_millis(50)));
        let (hold, release) = std::sync::mpsc::channel::<()>();
        let (held, is_held) = std::sync::mpsc::channel();
        let holder = {
            let executor = Arc::clone(&executor);
            std::thread::spawn(move || {
                executor
                    .run(64 * 1024, || {
                        held.send(()).unwrap();
                        let _ = release.recv();
                    })
                    .unwrap();
            })
        };
        is_held.recv().unwrap();
        // One waiter is allowed; it times out. While it waits, a second is refused.
        let waiter = {
            let executor = Arc::clone(&executor);
            std::thread::spawn(move || executor.run(1024, || ()))
        };
        while executor.budget.lock().unwrap().waiting == 0 {
            std::thread::yield_now();
        }
        assert_eq!(executor.run(1024, || ()), Err(Busy));
        assert_eq!(waiter.join().unwrap(), Err(Busy));
        drop(hold);
        holder.join().unwrap();
        // A panicking derivation releases its memory.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.run(64 * 1024, || panic!("synthetic failure"))
        }));
        assert!(result.is_err());
        assert_eq!(executor.run(64 * 1024, || 7), Ok(7));
    }
}
