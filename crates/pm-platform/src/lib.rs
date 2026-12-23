//! Platform adapters shared by the service and lightweight clients.
#[cfg(feature = "clipboard")]
pub mod clipboard;
pub mod endpoint;
pub mod file;
pub mod process;
