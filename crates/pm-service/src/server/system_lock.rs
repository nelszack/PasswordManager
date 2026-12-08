//! OS event sources never carry credentials. A callback locks the existing
//! session through its control mailbox, using the explicit-lock cleanup path.
use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::watch;

type Lock = Arc<dyn Fn() + Send + Sync>;
/// Whether a vault session is open, so polling sources can idle while locked.
type Unlocked = Arc<dyn Fn() -> bool + Send + Sync>;
/// Monitoring problems by source; a watch so status subscribers see changes.
type Warnings = Arc<watch::Sender<BTreeMap<&'static str, String>>>;

pub(super) struct Monitor {
    stopped: Arc<AtomicBool>,
    warnings: Warnings,
}

/// Handed to a platform backend; platforms without one only record a warning.
#[cfg(any(test, target_os = "linux", target_os = "windows", target_os = "macos"))]
#[derive(Clone)]
struct Watch {
    stopped: Arc<AtomicBool>,
    warnings: Warnings,
    lock: Lock,
    unlocked: Unlocked,
}

#[cfg(any(test, target_os = "linux", target_os = "windows", target_os = "macos"))]
impl Watch {
    fn lock(&self) {
        if !self.stopped.load(Ordering::Acquire) {
            (self.lock)();
        }
    }
    // Cocoa observer registration has no fallible setup result to report.
    #[cfg(any(test, not(target_os = "macos")))]
    fn warning(&self, source: &'static str, error: impl std::fmt::Display) {
        record_warning(&self.warnings, source, error);
    }
    fn ready(&self, source: &'static str) {
        self.warnings
            .send_if_modified(|warnings| warnings.remove(source).is_some());
    }
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
    /// Polling sources skip their work while no vault session is open. A lock
    /// already in progress still runs; the next poll repeats it if needed.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn unlocked(&self) -> bool {
        (self.unlocked)()
    }
}

impl Monitor {
    pub(super) fn start(lock: Lock, unlocked: Unlocked) -> Arc<Self> {
        let monitor = Arc::new(Self {
            stopped: Arc::new(AtomicBool::new(false)),
            warnings: Arc::new(watch::Sender::new(BTreeMap::new())),
        });
        #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
        platform_start(Watch {
            stopped: monitor.stopped.clone(),
            warnings: monitor.warnings.clone(),
            lock,
            unlocked,
        });
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            drop((lock, unlocked));
            record_warning(
                &monitor.warnings,
                "platform",
                "screen-lock/suspend notifications are unsupported on this OS",
            );
        }
        monitor
    }
    pub(super) fn warning(&self) -> Option<String> {
        let warnings = self.warnings.borrow();
        (!warnings.is_empty()).then(|| warnings.values().cloned().collect::<Vec<_>>().join("; "))
    }
    /// Changes whenever a monitoring warning appears or clears.
    pub(super) fn subscribe(&self) -> watch::Receiver<BTreeMap<&'static str, String>> {
        self.warnings.subscribe()
    }
    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn platform_start(watch: Watch) {
    #[cfg(target_os = "linux")]
    linux::start(watch);
    #[cfg(target_os = "windows")]
    windows::start(watch);
    #[cfg(target_os = "macos")]
    macos::start(watch);
}

#[cfg(any(test, not(target_os = "macos")))]
fn record_warning(
    warnings: &watch::Sender<BTreeMap<&'static str, String>>,
    source: &'static str,
    error: impl std::fmt::Display,
) {
    let warning = format!("System lock monitoring ({source}): {error}");
    warnings.send_if_modified(|warnings| {
        let changed = warnings.get(source) != Some(&warning);
        if changed {
            warnings.insert(source, warning);
        }
        changed
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stopped_watch_cannot_lock_a_later_session_and_warnings_are_signalled() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = calls.clone();
        let monitor = Monitor {
            stopped: Arc::new(AtomicBool::new(false)),
            warnings: Arc::new(watch::Sender::new(BTreeMap::new())),
        };
        let mut changes = monitor.subscribe();
        let watch = Watch {
            stopped: monitor.stopped.clone(),
            warnings: monitor.warnings.clone(),
            lock: Arc::new(move || {
                count.fetch_add(1, Ordering::Relaxed);
            }),
            unlocked: Arc::new(|| true),
        };
        watch.lock();
        watch.warning("test", "unavailable");
        assert!(monitor.warning().unwrap().contains("unavailable"));
        assert!(changes.has_changed().unwrap(), "a new warning is signalled");
        changes.mark_unchanged();
        watch.warning("test", "unavailable");
        assert!(!changes.has_changed().unwrap(), "a repeated warning is not");
        monitor.stop();
        watch.lock();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        watch.ready("test");
        assert!(monitor.warning().is_none());
        assert!(
            changes.has_changed().unwrap(),
            "a cleared warning is signalled"
        );
    }
}
