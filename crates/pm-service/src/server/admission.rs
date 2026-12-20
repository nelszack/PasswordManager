//! Memory and connection admission (docs/development.md, "Request
//! admission"). A request is admitted before its body is read and keeps its
//! memory through queueing, execution and reply delivery, so the budget
//! bounds what is actually alive, not just what is being decoded. Replies are
//! admitted separately, before they are encoded. A small reserve in each
//! budget keeps lock, stop, status and operation checks admissible while bulk
//! work holds everything else: only their requests keep reserved memory, and
//! only their replies may take it.
use super::*;
use tokio::sync::OwnedSemaphorePermit;

/// Request frames and their decoded form (twice the frame size).
pub(super) const REQUEST_MEMORY_KIB: u32 = 64 * 1024;
/// Encoded reply frames waiting to be written.
pub(super) const REPLY_MEMORY_KIB: u32 = 64 * 1024;
/// Held back in each budget for control work (see [`is_control`]).
pub(super) const RESERVED_KIB: u32 = 2 * 1024;
/// The largest frame that may use the reserve: control requests and their
/// replies are far smaller.
pub(super) const SMALL_FRAME: usize = 64 * 1024;
/// How long admission waits for memory held by running requests.
pub(super) const ADMISSION_WAIT: Duration = CLIENT_IO_TIMEOUT;
/// Connections beyond [`MAX_CLIENT_CONNECTIONS`], for control requests only.
pub(super) const RESERVED_CONNECTIONS: usize = 8;

/// Work that must stay possible however busy the server is.
pub(super) fn is_control(command: &ServerCommand) -> bool {
    matches!(
        command,
        ServerCommand::Kill
            | ServerCommand::Lock(_)
            | ServerCommand::OperationStatus(_)
            | ServerCommand::Status
    )
}

/// Both memory budgets of one server.
pub(super) struct Memory {
    pub(super) requests: Budget,
    pub(super) replies: Budget,
}

impl Default for Memory {
    fn default() -> Self {
        Self {
            requests: Budget::new(REQUEST_MEMORY_KIB, RESERVED_KIB),
            replies: Budget::new(REPLY_MEMORY_KIB, RESERVED_KIB),
        }
    }
}

/// A byte budget in KiB with a reserve for small control frames.
pub(super) struct Budget {
    general: Arc<Semaphore>,
    reserve: Arc<Semaphore>,
    limit_kib: u32,
    wait: Duration,
}

/// Memory held by one request or reply. Dropping it returns the memory.
#[derive(Debug)]
pub(super) struct Admission {
    _permit: OwnedSemaphorePermit,
    kib: u32,
    reserved: bool,
}

impl Admission {
    #[cfg(test)]
    pub(super) fn kib(&self) -> u32 {
        self.kib
    }
}

fn kib(bytes: usize) -> Option<u32> {
    u32::try_from(bytes.div_ceil(1024))
        .ok()
        .map(|kib| kib.max(1))
}

impl Budget {
    pub(super) fn new(total_kib: u32, reserved_kib: u32) -> Self {
        let general = total_kib.saturating_sub(reserved_kib);
        Self {
            general: Arc::new(Semaphore::new(general as usize)),
            reserve: Arc::new(Semaphore::new(reserved_kib as usize)),
            limit_kib: general,
            wait: ADMISSION_WAIT,
        }
    }

    /// The same budget with another admission wait.
    #[cfg(test)]
    pub(super) fn waiting(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Admit `bytes` now if possible. A small frame that `may_reserve` may use
    /// the reserve when the rest is taken; anything else waits (normally
    /// [`ADMISSION_WAIT`]) for running work to return memory. `None`: more
    /// than the whole budget, or the wait ran out.
    ///
    /// A request is admitted before its command is known, so it may reserve
    /// and then [`Budget::settle`]s. A reply knows its request: only a control
    /// request's reply may reserve.
    pub(super) async fn admit(&self, bytes: usize, may_reserve: bool) -> Option<Admission> {
        let kib = kib(bytes)?;
        if kib > self.limit_kib {
            return None;
        }
        if let Ok(permit) = Arc::clone(&self.general).try_acquire_many_owned(kib) {
            return Some(Admission {
                _permit: permit,
                kib,
                reserved: false,
            });
        }
        if may_reserve
            && bytes <= SMALL_FRAME
            && let Ok(permit) = Arc::clone(&self.reserve).try_acquire_many_owned(kib)
        {
            return Some(Admission {
                _permit: permit,
                kib,
                reserved: true,
            });
        }
        self.wait_general(kib).await
    }

    /// Only control work may keep reserved memory; other work trades it for
    /// general memory (waiting as [`Budget::admit`] does) so the reserve stays
    /// free for the next lock.
    pub(super) async fn settle(&self, admission: Admission, control: bool) -> Option<Admission> {
        if !admission.reserved || control {
            return Some(admission);
        }
        let kib = admission.kib;
        drop(admission);
        self.wait_general(kib).await
    }

    async fn wait_general(&self, kib: u32) -> Option<Admission> {
        let permit =
            tokio::time::timeout(self.wait, Arc::clone(&self.general).acquire_many_owned(kib))
                .await
                .ok()?
                .ok()?;
        Some(Admission {
            _permit: permit,
            kib,
            reserved: false,
        })
    }

    #[cfg(test)]
    pub(super) fn available_kib(&self) -> (usize, usize) {
        (
            self.general.available_permits(),
            self.reserve.available_permits(),
        )
    }
}

/// The size `value` has once encoded as named MessagePack, without
/// allocating it: reply memory is admitted before the reply is encoded.
pub(super) fn encoded_len(value: &impl serde::Serialize) -> std::io::Result<usize> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    rmp_serde::encode::write_named(&mut count, value).map_err(std::io::Error::other)?;
    Ok(count.0)
}

/// Write one frame in bounded pieces. Each piece must make progress within
/// [`WRITE_STALL`]; a large reply to a slow reader is not cut off by a
/// deadline sized for a small one.
pub(super) const WRITE_STALL: Duration = Duration::from_secs(2);
const WRITE_CHUNK: usize = 256 * 1024;

pub(super) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &[u8],
) -> std::io::Result<()> {
    let stalled = || {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "server response write timed out",
        )
    };
    for chunk in frame.chunks(WRITE_CHUNK) {
        tokio::time::timeout(WRITE_STALL, stream.write_all(chunk))
            .await
            .map_err(|_| stalled())??;
    }
    tokio::time::timeout(WRITE_STALL, stream.flush())
        .await
        .map_err(|_| stalled())?
}

/// Connection slots, with a few held back for control requests.
pub(super) struct Connections {
    general: Arc<Semaphore>,
    reserve: Arc<Semaphore>,
}

/// One connection's slot; a reserved one may carry only control requests.
pub(super) struct ConnectionSlot {
    _permit: OwnedSemaphorePermit,
    pub(super) reserved: bool,
}

impl Connections {
    pub(super) fn new(general: usize, reserved: usize) -> Self {
        Self {
            general: Arc::new(Semaphore::new(general)),
            reserve: Arc::new(Semaphore::new(reserved)),
        }
    }

    /// A slot now, or `None` when both are full; the accept loop never waits.
    pub(super) fn try_slot(&self) -> Option<ConnectionSlot> {
        if let Ok(permit) = Arc::clone(&self.general).try_acquire_owned() {
            return Some(ConnectionSlot {
                _permit: permit,
                reserved: false,
            });
        }
        Arc::clone(&self.reserve)
            .try_acquire_owned()
            .ok()
            .map(|permit| ConnectionSlot {
                _permit: permit,
                reserved: true,
            })
    }
}
