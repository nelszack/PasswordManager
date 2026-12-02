//! Shared command and response contracts, secret ownership, and wire encryption.
//! This crate has no vault storage, HTTP, clipboard, or GUI implementation.
pub mod autofill;
#[cfg(feature = "cli")]
mod cli_values;
pub mod cloud;
pub mod generator;
pub mod item_profile;
pub mod protocol;
pub mod secret;
pub mod types;
pub mod vault;
