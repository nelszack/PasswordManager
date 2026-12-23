//! Authenticated clients and terminal rendering without vault storage or HTTP.
pub use pm_contracts::{protocol, secret, terminal, types, vault};
pub use pm_platform::{endpoint, file};
mod client;
pub use client::*;
