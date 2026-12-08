mod channel;
#[doc(hidden)]
pub mod presentation;
#[cfg(target_os = "windows")]
mod shutdown;
mod transport;
pub use channel::Persistent;
pub use presentation::Style;
pub use transport::{
    AuthenticatedClient, RequestFailure, RequestFailureKind, StatusEvents, StatusEventsShutdown,
};
pub fn render_response(style: Style, payload: &crate::protocol::ResponsePayload) -> String {
    presentation::render(style, payload)
}
/// Escape text for the terminal. The copy is wiped on drop because command
/// output can contain secrets.
pub fn terminal_output(text: &str) -> zeroize::Zeroizing<String> {
    crate::terminal::output(text)
}

/// Escape untrusted metadata without allowing it to change terminal layout.
pub fn terminal_metadata(text: &str) -> zeroize::Zeroizing<String> {
    crate::terminal::metadata(text)
}
