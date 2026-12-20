//! The desktop service: the authenticated local server, the browser
//! native-messaging host, CLI argument definitions, and desktop integration
//! (launcher, Duo alerts) shared by the CLI and the desktop app. The vault core
//! lives in `pm-core` and is re-exported here under its historical paths.
pub mod cli;
pub use pm_client as client;
pub use pm_core::{
    clipboard, clock, cloud, config, encryption, file, item_profile, mobile, passkey, password,
    protocol, secret, types, vault, vault_names,
};
pub use pm_platform::process;
pub mod desktop;
pub mod docs;
pub mod duo_notify;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod native_messaging;
pub(crate) use pm_core::operations;
pub mod server;
#[cfg(test)]
pub(crate) use pm_core::fixtures::duo;

#[cfg(feature = "fuzzing")]
pub mod fuzz_support {
    /// Parse a framed native request and validate its command without contacting
    /// the server, touching files, or printing any synthetic secrets.
    pub fn native_message(data: &[u8]) {
        crate::native_messaging::fuzz_message(data);
        let _ = crate::protocol::decode_responses(data);
        if let Ok(mut request) = rmp_serde::from_slice::<crate::protocol::RequestEnvelope>(data) {
            let _ = request.validate();
            zeroize::Zeroize::zeroize(&mut request);
        }
    }

    pub fn imports(data: &[u8]) {
        if let Ok(text) = std::str::from_utf8(data) {
            pm_core::fuzz_support::imports(text);
        }
    }

    pub fn attachment_blobs(data: &[u8]) {
        pm_core::fuzz_support::attachment_blobs(data);
    }
}
