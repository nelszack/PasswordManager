mod channel;
#[doc(hidden)]
pub mod presentation;
#[cfg(target_os = "windows")]
mod shutdown;
mod transport;
/// Escape text for the terminal. The copy is wiped on drop because command
/// output can contain secrets.
pub use crate::terminal::output as terminal_output;
pub use channel::Persistent;
pub use presentation::{Style, render as render_response};
pub use transport::{
    AuthenticatedClient, RequestFailure, RequestFailureKind, StatusEvents, StatusEventsShutdown,
};

/// Escape untrusted metadata without allowing it to change terminal layout.
pub use crate::terminal::metadata as terminal_metadata;
