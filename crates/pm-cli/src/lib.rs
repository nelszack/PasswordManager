//! CLI command dispatch for the `pm` executable. It lives outside the root
//! package so it depends on the service alone: a desktop edit relinks `pm`
//! without rebuilding the CLI, and after a core or service change the CLI and
//! the desktop crate build in parallel. Only `run` and the `Output` printer are
//! public, for `src/main.rs`.
use pm_service::{
    cli::CliCommands,
    client, config,
    protocol::{ProtocolResponse, RequestEnvelope},
    server::is_running,
    types::ServerCommand,
};

#[doc(hidden)]
pub mod output;
use output::Output;
pub(crate) mod duo;
mod local;
#[doc(hidden)]
pub mod prompt;
mod remote;
mod session;
mod sync;
mod totp;
mod vaults;

#[doc(hidden)]
pub async fn run(
    command: CliCommands,
    conf: config::Config,
    config_file: std::path::PathBuf,
    client: client::AuthenticatedClient,
    console: Output,
) {
    let port = client.port;
    // Each probe is a full authenticated round trip; run it only when needed.
    let running = std::cell::OnceCell::new();
    let server_running = || *running.get_or_init(|| is_running(port));
    let configured = std::cell::OnceCell::new();
    let configured_server_running = || {
        *configured.get_or_init(|| {
            if port == conf.server.port {
                server_running()
            } else {
                is_running(conf.server.port)
            }
        })
    };
    if let Some(command) = local::run(
        command,
        &conf,
        &config_file,
        &client,
        &server_running,
        &configured_server_running,
        &console,
    )
    .await
    {
        remote::run(command, &conf, &client, &console).await;
    }
}

/// Send without a separate status probe: a probe is a full authenticated
/// round trip before every command. Only a failed connection, where nothing
/// was sent, means the server is stopped. Creating or opening a vault then
/// starts it and sends the same request once more; a request that may have
/// reached the server is never retried.
pub(crate) fn request(
    client: &client::AuthenticatedClient,
    envelope: &RequestEnvelope,
    console: &Output,
) -> Result<ProtocolResponse, client::RequestFailure> {
    match client.request_envelope_ref_tracked(envelope) {
        // Nothing was sent. An unauthenticated listener is reported by
        // `start` (another program on the port) rather than as a stopped server.
        Err(failure)
            if !failure.sent
                && failure.kind != client::RequestFailureKind::Other
                && matches!(
                    envelope.command,
                    ServerCommand::New(_)
                        | ServerCommand::CreateAndOpen { .. }
                        | ServerCommand::Unlock(_)
                ) =>
        {
            start_server(client.port, console);
            // `pm new` reports the created vault itself; unlocking says the server started.
            if matches!(envelope.command, ServerCommand::Unlock(_)) {
                console.print_note("Started the background server.");
            }
            client.request_envelope_ref_tracked(envelope)
        }
        result => result.map_err(explain_stopped),
    }
}

/// [`request`] for commands that never start the server.
pub(crate) fn send(
    client: &client::AuthenticatedClient,
    envelope: &RequestEnvelope,
) -> Result<ProtocolResponse, client::RequestFailure> {
    client
        .request_envelope_ref_tracked(envelope)
        .map_err(explain_stopped)
}

/// [`send`] with the failure described, like `AuthenticatedClient::request_response`.
pub(crate) fn send_command(
    client: &client::AuthenticatedClient,
    command: ServerCommand,
) -> Result<ProtocolResponse, String> {
    let envelope = zeroize::Zeroizing::new(RequestEnvelope::new(command));
    send(client, &envelope).map_err(|failure| failure.describe(envelope.operation_id.as_deref()))
}

fn explain_stopped(failure: client::RequestFailure) -> client::RequestFailure {
    if !failure.not_connected() {
        return failure;
    }
    let none_yet = pm_service::vault::list_vaults().is_ok_and(|vaults| vaults.is_empty());
    client::RequestFailure {
        message: if none_yet {
            "No vault yet. Create one with `pm new --name NAME` (it starts the background server \
             for you)."
        } else {
            "Server is not running, so no vault is open. Run `pm unlock` to start it and open \
             your vault."
        }
        .into(),
        ..failure
    }
}

fn start_server(port: u16, console: &Output) {
    if let Err(error) = pm_service::server::start(port) {
        let hint = if matches!(error, pm_service::server::StartError::PortInUse(_)) {
            format!(
                " Another program uses port {port}. Choose a free one with `pm config \
                 --server-port PORT`, or use `--port PORT` for this command."
            )
        } else {
            String::new()
        };
        let error = error.to_string();
        let error = error.trim_end_matches('.');
        console.exit_error(&format!("Could not start the server: {error}.{hint}"), 1);
    }
}
