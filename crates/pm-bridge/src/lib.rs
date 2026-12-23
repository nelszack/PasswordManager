//! The browser's native-messaging host. Browsers start one per extension
//! connection; the extension keeps a single connection, so one `pm-bridge`
//! process carries every request and status subscription (see
//! docs/development.md, "Native bridge").
//!
//! - [`frame`]: native-messaging framing and the 1 MiB reply limit.
//! - [`request`]: validation of untrusted browser requests and their
//!   translation into service commands.
//! - [`mux`]: request IDs, lanes with reserved control capacity, per-request
//!   deadlines, cancellation and status streams over the one port.
//! - [`desktop`]: opening the desktop app for `openDesktop`.
mod desktop;
mod frame;
mod mux;
mod request;
#[cfg(test)]
mod test_port;

use pm_client::{AuthenticatedClient, StatusEvents};
use std::{
    io::{self, Write},
    sync::Arc,
};
use zeroize::Zeroize;

/// The service behind the bridge: one persistent channel shared by every
/// lane, plus one connection per status subscription.
struct Service {
    client: AuthenticatedClient,
}

impl mux::Backend for Service {
    fn handle(&self, request: request::NativeRequest) -> request::NativeResponse {
        request::handle_request(&self.client, request, desktop::launch)
    }

    fn subscribe(&self) -> Result<Box<dyn mux::Subscription>, String> {
        Ok(Box::new(self.client.status_events()?))
    }
}

impl mux::Subscription for StatusEvents {
    fn stopper(&self) -> Result<Box<dyn Fn() + Send + Sync>, String> {
        let handle = self.shutdown_handle()?;
        Ok(Box::new(move || handle.shutdown()))
    }

    fn next(&mut self) -> Result<(serde_json::Value, Option<String>), String> {
        let response = self.recv()?;
        Ok((response.payload.into_json(), response.session_id))
    }
}

/// Run the bridge on standard input and output until the browser closes it.
pub fn main() {
    // Before the first request: replies carry secrets the browser asked for.
    if let Err(error) = pm_platform::process::harden() {
        eprintln!("pm-bridge: could not protect this process's memory from inspection: {error}");
        std::process::exit(1);
    }
    let service = Arc::new(Service {
        client: AuthenticatedClient::new().persistent(),
    });
    if let Err(error) = mux::serve(
        service,
        io::stdin().lock(),
        io::stdout(),
        mux::Limits::default(),
    ) {
        eprintln!("pm-bridge: {error}");
        std::process::exit(1);
    }
}

/// Answer a browser that still starts `pm` itself through a registration
/// from before the bridge: reply to its first request with how to fix it,
/// then exit.
pub fn refuse_legacy_registration() {
    let mut stdin = io::stdin().lock();
    let id = match frame::read_message(&mut stdin) {
        Ok(Some(mut payload)) => {
            let id = serde_json::from_slice::<serde_json::Value>(&payload)
                .ok()
                .and_then(|request| request.get("id").and_then(serde_json::Value::as_u64))
                .unwrap_or(0);
            payload.zeroize();
            id
        }
        _ => return,
    };
    let response = request::NativeResponse::error(
        id,
        "This browser is registered with an older Password Manager bridge. Run pm native-host \
         install, then reload the extension.",
    );
    let mut stdout = io::stdout().lock();
    let _ = frame::write_message(&mut stdout, &response).and_then(|()| {
        stdout
            .flush()
            .map_err(|error| format!("could not write native response: {error}"))
    });
}

/// Parse a framed native request and validate its command without contacting
/// a service.
#[cfg(feature = "fuzzing")]
pub fn fuzz_message(data: &[u8]) {
    if let Ok(Some(mut payload)) = frame::read_message(&mut std::io::Cursor::new(data)) {
        if let Ok(mut request) = serde_json::from_slice::<request::NativeRequest>(&payload) {
            if request.validate().is_ok()
                && let Ok(mut command) = request::command_for_request(&mut request)
            {
                command.zeroize();
            }
            request.zeroize();
        }
        payload.zeroize();
    }
}
