//! The service's private local endpoint (docs/development.md, "Local
//! endpoint"): a Unix domain socket in an owner-only directory, or a named
//! pipe whose DACL admits only the current user. Both ends check that the
//! other runs as the same user before exchanging anything, so no bearer token
//! is needed and no other account (or remote machine) can reach the service.
//!
//! Same-user processes are not separated: the OS lets them connect just as
//! they could read the token file the TCP listener used to need.
use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

/// The endpoint of the service that owns `data` (normally [`crate::file::data_dir`]).
/// Each data directory has its own, so test and portable profiles never meet.
pub fn service_endpoint_for(data: &Path) -> PathBuf {
    platform::endpoint_for(&tag(data))
}

/// The endpoint for the default data directory.
pub fn service_endpoint() -> PathBuf {
    service_endpoint_for(&crate::file::data_dir())
}

/// A short stable name for a data directory. Not a secret: it only keeps
/// endpoints of different profiles apart.
fn tag(data: &Path) -> String {
    let hash = blake3::hash(data.as_os_str().as_encoded_bytes()).to_hex();
    hash[..16].to_owned()
}

/// Connect to the service at `endpoint` and verify it runs as this user.
///
/// A missing or refused endpoint fails with [`io::ErrorKind::NotFound`] or
/// [`io::ErrorKind::ConnectionRefused`] (the service is stopped);
/// [`io::ErrorKind::PermissionDenied`] means the endpoint or its peer belongs
/// to someone else and nothing must be sent.
pub fn connect(endpoint: &Path, timeout: Duration) -> io::Result<LocalStream> {
    platform::connect(endpoint, timeout).map(LocalStream)
}

/// A connected, peer-verified local stream (blocking).
pub struct LocalStream(platform::Stream);

impl LocalStream {
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(timeout)
    }
    /// Another handle to the same connection, for a reader thread.
    pub fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }
    /// End the connection in both directions and wake a blocked read or
    /// write on any handle to it.
    pub fn shutdown(&self) {
        self.0.shutdown();
    }
    /// A handle to the service process that stays valid after it exits, so
    /// a caller can wait for it without trusting a reusable process ID.
    #[cfg(windows)]
    pub fn server_process(&self) -> io::Result<std::os::windows::io::OwnedHandle> {
        self.0.server_process()
    }
}

impl Read for LocalStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for LocalStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write(buffer)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// A write that failed after the OS accepted it: some or all of it may have
/// reached the peer. See [`possibly_delivered`].
#[derive(Debug)]
struct PossiblyDelivered(io::Error);

impl std::fmt::Display for PossiblyDelivered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for PossiblyDelivered {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Whether a failed [`LocalStream`] write may still have delivered bytes, so
/// what it carried must not be sent again. False only when the write provably
/// never started: the OS refused it before accepting it (a Unix socket write
/// that fails moves nothing; on Windows, `WriteFile` failed at once).
pub fn possibly_delivered(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<PossiblyDelivered>())
}

/// `error`, marked as [`possibly_delivered`]: for a transport whose failed
/// write may have reached the peer.
pub fn possibly_delivered_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), PossiblyDelivered(error))
}

/// How an operation the OS accepted ends when it did not complete normally
/// (it timed out and was cancelled, or failed). A read returns the bytes it
/// moved, so none are lost from the stream. A write is possibly delivered
/// whatever count the OS gives: a cancelled pipe write can report zero bytes
/// after the reader consumed part of it, and resuming from a partial count
/// could repeat or skip bytes. The connection must end there.
#[cfg_attr(not(windows), allow(dead_code))]
fn unfinished(write: bool, transferred: u32, error: io::Error) -> io::Result<u32> {
    if write {
        Err(possibly_delivered_error(error))
    } else if transferred > 0 {
        Ok(transferred)
    } else {
        Err(error)
    }
}

/// Create (if needed) and secure the directory that holds a Unix endpoint:
/// it must be a real directory owned by this user, and is made 0700.
#[cfg(unix)]
pub fn prepare_private_dir(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let metadata = owned_directory(directory)?;
    use std::os::unix::fs::MetadataExt;
    if metadata.mode() & 0o077 != 0 {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    verify_private_dir(directory)
}

/// Check, without changing anything, that `directory` is a real directory
/// owned by this user that no one else can enter.
#[cfg(unix)]
pub fn verify_private_dir(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = owned_directory(directory)?;
    if metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is accessible to other users", directory.display()),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn owned_directory(directory: &Path) -> io::Result<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::symlink_metadata(directory)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a directory", directory.display()),
        ));
    }
    if metadata.uid() != current_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} belongs to another user", directory.display()),
        ));
    }
    Ok(metadata)
}

/// The effective user ID of this process.
#[cfg(unix)]
pub fn current_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// The user ID the kernel recorded for the peer of a connected Unix socket.
#[cfg(unix)]
pub fn peer_uid(socket: &impl std::os::fd::AsFd) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_fd().as_raw_fd();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut credentials = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `fd` is a live socket borrowed for the call, and the out
        // pointers refer to a correctly sized ucred and its length.
        let status = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut credentials).cast(),
                &mut length,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        if length as usize != size_of::<libc::ucred>() {
            return Err(io::Error::other("unexpected peer credential size"));
        }
        Ok(credentials.uid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: `fd` is a live socket borrowed for the call; both out
        // pointers are valid.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}

/// Whether the process with this ID runs as the current user. A process this
/// user may not even query (another account, or protected) is not.
#[cfg(windows)]
pub fn process_is_current_user(pid: u32) -> io::Result<bool> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: OpenProcess takes no pointers; a null result is checked.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Ok(false);
    }
    // SAFETY: the handle was just returned by OpenProcess and is owned here.
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    let current = crate::file::windows_acl::CurrentUser::query()?;
    // SAFETY: `process` is a live handle with query access for the call.
    match unsafe { crate::file::windows_acl::CurrentUser::of_process(process.as_raw_handle()) } {
        Ok(user) => Ok(user.same_user(&current)),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether the client connected to a server pipe instance runs as the current
/// user. `pipe` must be a live server-end pipe handle.
#[cfg(windows)]
pub fn pipe_client_is_current_user(
    pipe: std::os::windows::io::BorrowedHandle<'_>,
) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut pid = 0u32;
    // SAFETY: `pipe` is borrowed for the call; `pid` is a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    process_is_current_user(pid)
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::net::UnixStream;

    /// `$XDG_RUNTIME_DIR/pm` when the session has one (a per-user tmpfs the
    /// login manager creates 0700), otherwise `pm-<uid>` in the temporary
    /// directory, checked for ownership and permissions before every use.
    fn runtime_dir() -> PathBuf {
        match std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
        {
            Some(runtime) => runtime.join("pm"),
            None => std::env::temp_dir().join(format!("pm-{}", current_uid())),
        }
    }

    pub(super) fn endpoint_for(tag: &str) -> PathBuf {
        runtime_dir().join(format!("{tag}.sock"))
    }

    pub(super) fn connect(endpoint: &Path, _timeout: Duration) -> io::Result<Stream> {
        let directory = endpoint.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "endpoint has no directory")
        })?;
        // A missing directory means no service has run in this session.
        verify_private_dir(directory)?;
        let stream = UnixStream::connect(endpoint)?;
        if peer_uid(&stream)? != current_uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the password manager endpoint belongs to another user",
            ));
        }
        Ok(Stream(stream))
    }

    pub(super) struct Stream(UnixStream);

    impl Stream {
        pub(super) fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_read_timeout(timeout)
        }
        pub(super) fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_write_timeout(timeout)
        }
        pub(super) fn try_clone(&self) -> io::Result<Self> {
            self.0.try_clone().map(Self)
        }
        pub(super) fn shutdown(&self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
        pub(super) fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.read(buffer)
        }
        pub(super) fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.write(buffer)
        }
        pub(super) fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
}

#[cfg(windows)]
mod platform {
    //! Overlapped named-pipe I/O, so reads and writes honour timeouts and a
    //! shutdown from another thread wakes them, as socket timeouts do.
    use super::*;
    use std::{
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        ptr,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Instant,
    };
    use windows_sys::Win32::{
        Foundation::{
            ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE,
            HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, ReadFile, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, WriteFile,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW},
            Threading::{
                CreateEventW, INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
            },
        },
    };

    pub(super) fn endpoint_for(tag: &str) -> PathBuf {
        PathBuf::from(format!(r"\\.\pipe\password-manager-{tag}"))
    }

    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "endpoint name contains a NUL character",
            ));
        }
        name.push(0);
        Ok(name)
    }

    pub(super) fn connect(endpoint: &Path, timeout: Duration) -> io::Result<Stream> {
        let name = wide(endpoint)?;
        let deadline = Instant::now() + timeout;
        let handle = loop {
            // SAFETY: `name` is NUL-terminated UTF-16 that outlives the call;
            // the null security attributes and template are permitted.
            // SECURITY_IDENTIFICATION keeps the server from impersonating us.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                // SAFETY: a valid handle that nothing else owns.
                break unsafe { OwnedHandle::from_raw_handle(handle) };
            }
            let error = io::Error::last_os_error();
            let remaining = deadline.saturating_duration_since(Instant::now());
            if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) || remaining.is_zero() {
                return Err(error);
            }
            // Every instance is busy: wait for one to free up, then retry.
            let wait = u32::try_from(remaining.as_millis())
                .unwrap_or(u32::MAX)
                .max(1);
            // SAFETY: `name` is NUL-terminated and outlives the call.
            unsafe { WaitNamedPipeW(name.as_ptr(), wait) };
        };
        let mut pid = 0u32;
        // SAFETY: `handle` is a live client pipe handle; `pid` is valid.
        if unsafe { GetNamedPipeServerProcessId(handle.as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if !process_is_current_user(pid)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the password manager endpoint belongs to another user",
            ));
        }
        Ok(Stream {
            inner: Arc::new(Inner {
                handle,
                closed: AtomicBool::new(false),
            }),
            server: pid,
            read_timeout: None,
            write_timeout: None,
        })
    }

    struct Inner {
        handle: OwnedHandle,
        closed: AtomicBool,
    }

    impl Inner {
        fn raw(&self) -> HANDLE {
            self.handle.as_raw_handle()
        }
    }

    /// Clones share one handle, so [`Stream::shutdown`] cancels I/O issued
    /// through any of them.
    pub(super) struct Stream {
        inner: Arc<Inner>,
        server: u32,
        read_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    }

    struct Event(HANDLE);
    impl Drop for Event {
        fn drop(&mut self) {
            // SAFETY: created by CreateEventW and closed once.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }

    impl Stream {
        pub(super) fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            self.read_timeout = timeout;
            Ok(())
        }
        pub(super) fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
            self.write_timeout = timeout;
            Ok(())
        }
        pub(super) fn try_clone(&self) -> io::Result<Self> {
            Ok(Self {
                inner: Arc::clone(&self.inner),
                server: self.server,
                read_timeout: self.read_timeout,
                write_timeout: self.write_timeout,
            })
        }
        pub(super) fn shutdown(&self) {
            self.inner.closed.store(true, Ordering::SeqCst);
            // SAFETY: the handle is live; a null OVERLAPPED cancels every
            // pending operation on it, from any thread.
            unsafe { CancelIoEx(self.inner.raw(), ptr::null()) };
        }
        pub(super) fn server_process(&self) -> io::Result<OwnedHandle> {
            // SAFETY: OpenProcess takes no pointers; a null result is checked.
            let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, self.server) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: a fresh handle owned here.
            Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
        }

        /// Run one overlapped operation and wait for it, up to `timeout`. Once
        /// the OS has accepted it, a failure goes through [`unfinished`].
        fn overlapped(
            &self,
            timeout: Option<Duration>,
            write: bool,
            start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32,
        ) -> io::Result<u32> {
            let closed =
                || io::Error::new(io::ErrorKind::NotConnected, "the connection was shut down");
            if self.inner.closed.load(Ordering::SeqCst) {
                return Err(closed());
            }
            // SAFETY: null attributes and name are permitted; manual reset,
            // initially unsignalled.
            let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            let event = Event(event);
            // SAFETY: OVERLAPPED is plain data; all zero is its initial state.
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let handle = self.inner.raw();
            if start(handle, &mut overlapped) == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                    // Refused before it started: nothing moved.
                    return Err(error);
                }
            }
            // A shutdown that raced the start must still cancel this one.
            if self.inner.closed.load(Ordering::SeqCst) {
                // SAFETY: `overlapped` is the pending operation's own record.
                unsafe { CancelIoEx(handle, &overlapped) };
            }
            let milliseconds = timeout.map_or(INFINITE, |timeout| {
                u32::try_from(timeout.as_millis())
                    .unwrap_or(INFINITE - 1)
                    .clamp(1, INFINITE - 1)
            });
            // SAFETY: the event is live for the wait.
            let waited = unsafe { WaitForSingleObject(event.0, milliseconds) };
            let mut transferred = 0u32;
            if waited != WAIT_OBJECT_0 {
                let error = if waited == WAIT_TIMEOUT {
                    io::Error::new(io::ErrorKind::TimedOut, "pipe operation timed out")
                } else {
                    io::Error::last_os_error()
                };
                // SAFETY: cancel this operation, then wait for it to finish so
                // the kernel no longer writes to `overlapped` or the buffer.
                let completed = unsafe {
                    CancelIoEx(handle, &overlapped);
                    GetOverlappedResult(handle, &overlapped, &mut transferred, 1)
                } != 0;
                // The cancel can lose: an operation that completed normally
                // moved exactly what it reports.
                if completed {
                    return Ok(transferred);
                }
                return unfinished(write, transferred, error);
            }
            // SAFETY: the operation completed; this only reads its result.
            if unsafe { GetOverlappedResult(handle, &overlapped, &mut transferred, 0) } == 0 {
                let error = if self.inner.closed.load(Ordering::SeqCst) {
                    closed()
                } else {
                    io::Error::last_os_error()
                };
                return unfinished(write, transferred, error);
            }
            Ok(transferred)
        }

        pub(super) fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            let pointer = buffer.as_mut_ptr();
            match self.overlapped(self.read_timeout, false, |handle, overlapped| {
                // SAFETY: `pointer` is writable for `length` bytes, and
                // `overlapped` waits for completion before the buffer is freed.
                unsafe { ReadFile(handle, pointer, length, ptr::null_mut(), overlapped) }
            }) {
                Ok(read) => Ok(read as usize),
                // The server closed its end: end of stream.
                Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
                Err(error) => Err(error),
            }
        }

        pub(super) fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            let length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            let pointer = buffer.as_ptr();
            self.overlapped(self.write_timeout, true, |handle, overlapped| {
                // SAFETY: `pointer` is readable for `length` bytes until the
                // operation completes, which `overlapped` waits for.
                unsafe { WriteFile(handle, pointer, length, ptr::null_mut(), overlapped) }
            })
            .map(|written| written as usize)
        }

        pub(super) fn flush(&mut self) -> io::Result<()> {
            // Pipe writes complete once the server's buffer holds them.
            Ok(())
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::*;
    pub(super) fn endpoint_for(tag: &str) -> PathBuf {
        PathBuf::from(tag)
    }
    pub(super) fn connect(_: &Path, _: Duration) -> io::Result<Stream> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no local endpoint on this platform",
        ))
    }
    pub(super) struct Stream(std::convert::Infallible);
    impl Stream {
        pub(super) fn set_read_timeout(&mut self, _: Option<Duration>) -> io::Result<()> {
            match self.0 {}
        }
        pub(super) fn set_write_timeout(&mut self, _: Option<Duration>) -> io::Result<()> {
            match self.0 {}
        }
        pub(super) fn try_clone(&self) -> io::Result<Self> {
            match self.0 {}
        }
        pub(super) fn shutdown(&self) {
            match self.0 {}
        }
        pub(super) fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            match self.0 {}
        }
        pub(super) fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            match self.0 {}
        }
        pub(super) fn flush(&mut self) -> io::Result<()> {
            match self.0 {}
        }
    }
}

#[cfg(test)]
mod unfinished_tests {
    use super::{possibly_delivered, unfinished};
    use std::io;

    fn timed_out() -> io::Error {
        io::Error::new(io::ErrorKind::TimedOut, "pipe operation timed out")
    }

    #[test]
    fn an_accepted_write_that_did_not_finish_is_possibly_delivered_whatever_it_reports() {
        // Zero bytes reported after a cancel proves nothing: the reader may
        // have consumed a prefix. A partial count is no better.
        for transferred in [0, 17, 4096] {
            let error = unfinished(true, transferred, timed_out()).unwrap_err();
            assert!(possibly_delivered(&error), "{transferred}");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(error.to_string(), "pipe operation timed out");
        }
        // A read keeps what it moved, and fails only when it moved nothing.
        assert_eq!(unfinished(false, 17, timed_out()).unwrap(), 17);
        let error = unfinished(false, 0, timed_out()).unwrap_err();
        assert!(!possibly_delivered(&error));
        // An error the OS raised before accepting a write is not marked.
        assert!(!possibly_delivered(&io::Error::from(
            io::ErrorKind::BrokenPipe
        )));
    }
}

#[cfg(all(test, windows))]
mod pipe_tests {
    //! Real named pipes: a write the peer partly read before it was cancelled
    //! or the peer went away is possibly delivered; one refused at once is not.
    use super::*;
    use std::{
        io::Write,
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        sync::atomic::{AtomicUsize, Ordering},
        thread,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{PIPE_ACCESS_DUPLEX, ReadFile},
        System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
    };

    /// A blocking server end with small buffers, so a large write must wait
    /// for the reader.
    fn server() -> (PathBuf, OwnedHandle) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = PathBuf::from(format!(
            r"\\.\pipe\pm-endpoint-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: `name` is NUL-terminated; null security attributes use the
        // default DACL; the handle is checked and then owned.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(
            handle,
            INVALID_HANDLE_VALUE,
            "{}",
            io::Error::last_os_error()
        );
        // SAFETY: a fresh handle owned here.
        (path, unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    fn accept(server: &OwnedHandle) {
        // SAFETY: a live pipe handle; null OVERLAPPED waits synchronously.
        if unsafe { ConnectNamedPipe(server.as_raw_handle(), std::ptr::null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(ERROR_PIPE_CONNECTED as i32),
                "{error}"
            );
        }
    }

    /// Read exactly `count` bytes from the server end.
    fn read_prefix(server: &OwnedHandle, count: usize) {
        let mut buffer = vec![0u8; count];
        let mut done = 0;
        while done < count {
            let mut read = 0u32;
            // SAFETY: `buffer[done..]` is writable for its length.
            let ok = unsafe {
                ReadFile(
                    server.as_raw_handle(),
                    buffer[done..].as_mut_ptr(),
                    (count - done) as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0, "{}", io::Error::last_os_error());
            done += read as usize;
        }
    }

    const LARGE: usize = 1024 * 1024;

    #[test]
    fn a_write_cancelled_after_the_reader_took_a_prefix_is_possibly_delivered() {
        let (path, server) = server();
        let server = std::sync::Arc::new(server);
        let reader = {
            let server = server.clone();
            thread::spawn(move || {
                accept(&server);
                // Take a prefix, then stop reading until the write gave up.
                read_prefix(&server, 1000);
            })
        };
        let mut client = connect(&path, Duration::from_secs(5)).unwrap();
        client
            .set_write_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let error = client.write(&vec![7u8; LARGE]).unwrap_err();
        assert!(possibly_delivered(&error), "{error:?}");
        reader.join().unwrap();
    }

    #[test]
    fn a_write_cut_off_by_the_reader_going_away_is_possibly_delivered() {
        let (path, server) = server();
        let reader = thread::spawn(move || {
            accept(&server);
            read_prefix(&server, 1000);
            drop(server);
        });
        let mut client = connect(&path, Duration::from_secs(5)).unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let error = client.write(&vec![7u8; LARGE]).unwrap_err();
        assert!(possibly_delivered(&error), "{error:?}");
        reader.join().unwrap();
    }

    #[test]
    fn a_write_to_a_peer_already_gone_was_never_sent() {
        let (path, server) = server();
        let mut client = connect(&path, Duration::from_secs(5)).unwrap();
        accept(&server);
        drop(server);
        let error = client.write(b"request").unwrap_err();
        assert!(!possibly_delivered(&error), "{error:?}");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};

    #[test]
    fn each_data_directory_has_its_own_endpoint() {
        let first = service_endpoint_for(Path::new("/home/a/.local/share/pm"));
        assert_eq!(
            first,
            service_endpoint_for(Path::new("/home/a/.local/share/pm"))
        );
        assert_ne!(
            first,
            service_endpoint_for(Path::new("/home/b/.local/share/pm"))
        );
        // Short enough for sun_path on every supported system.
        assert!(first.as_os_str().len() < 104, "{}", first.display());
    }

    #[test]
    fn private_directories_are_created_owner_only_and_loose_ones_are_tightened() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("run");
        prepare_private_dir(&directory).unwrap();
        let mode = std::fs::metadata(&directory).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A client never trusts a directory others can enter...
        assert_eq!(
            verify_private_dir(&directory).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        // ...and the server, which owns it, tightens it before listening.
        prepare_private_dir(&directory).unwrap();
        verify_private_dir(&directory).unwrap();
    }

    #[test]
    fn symlinked_or_non_directory_endpoint_parents_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        prepare_private_dir(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            verify_private_dir(&link).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let file = root.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(prepare_private_dir(&file).is_err());
    }

    #[test]
    fn connections_report_the_peer_user_and_a_stopped_service() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("run");
        prepare_private_dir(&directory).unwrap();
        let endpoint = directory.join("service.sock");
        let error = connect(&endpoint, Duration::from_secs(1)).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let listener = UnixListener::bind(&endpoint).unwrap();
        let mut client = connect(&endpoint, Duration::from_secs(1)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        assert_eq!(peer_uid(&server).unwrap(), current_uid());
        client.write_all(b"ping").unwrap();
        let mut received = [0; 4];
        server.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ping");
        // A shutdown from another handle wakes a blocked read.
        let reader = client.try_clone().unwrap();
        let blocked = std::thread::spawn(move || {
            let mut reader = reader;
            reader.read(&mut [0; 1])
        });
        std::thread::sleep(Duration::from_millis(50));
        client.shutdown();
        assert!(matches!(blocked.join().unwrap(), Ok(0) | Err(_)));
    }

    #[test]
    fn an_endpoint_in_a_directory_others_can_enter_is_never_connected() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("run");
        prepare_private_dir(&directory).unwrap();
        let endpoint = directory.join("service.sock");
        let _listener = UnixListener::bind(&endpoint).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o711)).unwrap();
        let error = connect(&endpoint, Duration::from_secs(1)).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
