//! Vault core shared by the desktop service, the CLI, the Android adapter, and
//! the fuzz harness: item storage and encryption, cloud sync, Duo, password
//! generation, configuration, and the host-neutral operations layer.
//!
//! `pm-service` re-exports these modules under their historical paths, so
//! `pm_service::vault` (and the root package's `password_manager::vault`) is
//! `pm_core::vault`.
pub mod clipboard;
pub mod clock;
pub mod cloud;
pub mod config;
mod duo;
pub mod encryption;
mod http;
mod kdf;
pub use pm_contracts::item_profile;
pub use pm_platform::file;
/// In-process mobile API used by the Android JNI adapter.
pub mod mobile {
    pub use crate::vault::mobile::{Binary, Cancellation, MobileVault, envelope, wipe_response};
}
pub mod operations;
pub mod passkey;
pub mod password;
pub use pm_contracts::{protocol, secret, terminal, types};
pub mod vault;
pub mod vault_names;

/// Fuzz entry points that need crate-private parsers.
#[cfg(feature = "fuzzing")]
pub mod fuzz_support {
    pub fn imports(text: &str) {
        crate::vault::fuzz_imports(text);
    }
    /// Seal and open arbitrary content as an attachment blob, open arbitrary
    /// bytes as one, and decode them as a storage record with blob references.
    pub fn attachment_blobs(data: &[u8]) {
        crate::vault::fuzz_attachment_blobs(data);
    }
}

/// Fixtures for the service crate's tests; never enabled in shipped builds.
#[cfg(feature = "fixtures")]
pub mod fixtures {
    pub mod duo {
        pub use crate::duo::{PreparedRequest, crypto};
    }
    #[cfg(debug_assertions)]
    pub use crate::kdf::{Saturated, saturate_for_tests};
}

#[cfg(test)]
mod benchmarks;
