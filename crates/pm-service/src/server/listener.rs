//! The private local endpoint the service listens on (see
//! `pm_platform::endpoint` and docs/development.md, "Local endpoint").
//! Every accepted connection is checked to come from this user before any
//! of its bytes are read or a connection slot is spent on it.
use std::path::{Path, PathBuf};

#[cfg(unix)]
pub(crate) type Stream = tokio::net::UnixStream;
#[cfg(windows)]
pub(crate) type Stream = tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(unix)]
pub(crate) struct Listener {
    listener: tokio::net::UnixListener,
    path: PathBuf,
    /// The socket file this listener created, so dropping it never removes
    /// a socket a later server bound at the same path.
    identity: (u64, u64),
}

#[cfg(unix)]
impl Listener {
    /// Bind `path` in an owner-only directory. A stale socket there is
    /// replaced: the caller holds the data directory's server lock, so no
    /// other server for this data directory is running.
    pub(crate) fn bind(path: &Path) -> Result<Self, String> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        let directory = path
            .parent()
            .ok_or_else(|| format!("{} has no directory", path.display()))?;
        crate::endpoint::prepare_private_dir(directory)
            .map_err(|e| format!("could not secure {}: {e}", directory.display()))?;
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(path)
                .map_err(|e| format!("could not replace stale endpoint {}: {e}", path.display()))?,
            Ok(_) => return Err(format!("{} exists and is not a socket", path.display())),
            Err(_) => {}
        }
        let listener = tokio::net::UnixListener::bind(path)
            .map_err(|e| format!("could not listen on {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("could not secure {}: {e}", path.display()))?;
        let metadata = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            identity: (metadata.dev(), metadata.ino()),
        })
    }

    /// The next connection from this user. `Ok(None)`: a connection from
    /// anyone else, already closed.
    pub(crate) async fn accept(&mut self) -> std::io::Result<Option<Stream>> {
        let (stream, _) = self.listener.accept().await?;
        let user = crate::endpoint::current_uid();
        Ok((crate::endpoint::peer_uid(&stream).ok() == Some(user)).then_some(stream))
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
pub(crate) struct Listener {
    name: PathBuf,
    security: crate::file::PrivateSecurityAttributes,
    next: Stream,
}

#[cfg(unix)]
impl Listener {
    /// The service's listener. On Unix, [`Self::bind`]: a stale socket never
    /// blocks it.
    pub(crate) async fn open(path: &Path) -> Result<Self, String> {
        Self::bind(path)
    }
}

/// How long a starting service waits for its pipe name to be released.
#[cfg(windows)]
const NAME_RELEASE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(windows)]
impl Listener {
    /// Create the pipe with a DACL for the current user only, refusing
    /// remote clients. The first instance must be new, so the service never
    /// shares its name with a pipe some other process created first.
    /// The service itself uses [`Self::open`].
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn bind(name: &Path) -> Result<Self, String> {
        Self::try_bind(name).map_err(|e| format!("could not listen on {}: {e}", name.display()))
    }

    /// The service's listener: [`Self::bind`], waiting a few seconds while the
    /// name is taken. A pipe name exists while any end of any instance is
    /// open, so right after a service exits its clients still hold the name
    /// until they see their connections end and let go (at once, see
    /// `pm_client::client::channel`). A pipe someone else keeps open is
    /// still refused once the wait is over.
    pub(crate) async fn open(name: &Path) -> Result<Self, String> {
        let started = std::time::Instant::now();
        loop {
            match Self::try_bind(name) {
                Err(error)
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        && started.elapsed() < NAME_RELEASE_WAIT =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                bound => {
                    return bound
                        .map_err(|e| format!("could not listen on {}: {e}", name.display()));
                }
            }
        }
    }

    fn try_bind(name: &Path) -> std::io::Result<Self> {
        let security = crate::file::PrivateSecurityAttributes::new()?;
        let next = create(name, &security, true)?;
        Ok(Self {
            name: name.to_owned(),
            security,
            next,
        })
    }

    pub(crate) async fn accept(&mut self) -> std::io::Result<Option<Stream>> {
        let connected = self.next.connect().await;
        // Another instance must be waiting before this one is handed off, or
        // new clients would find no pipe.
        let next = create(&self.name, &self.security, false)?;
        let client = std::mem::replace(&mut self.next, next);
        connected?;
        use std::os::windows::io::{AsRawHandle, BorrowedHandle};
        // SAFETY: `client` owns the handle and outlives the borrow.
        let handle = unsafe { BorrowedHandle::borrow_raw(client.as_raw_handle()) };
        // Dropping an instance disconnects its client.
        Ok(crate::endpoint::pipe_client_is_current_user(handle)
            .unwrap_or(false)
            .then_some(client))
    }
}

#[cfg(windows)]
fn create(
    name: &Path,
    security: &crate::file::PrivateSecurityAttributes,
    first: bool,
) -> std::io::Result<Stream> {
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: the attributes are valid and outlive the call.
    unsafe { options.create_with_security_attributes_raw(name, security.as_ptr()) }
}
