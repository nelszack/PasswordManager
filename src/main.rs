use clap::CommandFactory;
use password_manager::{
    cli::{Cli, CliCommands, DuoCommands, cli_parse},
    client, clipboard,
    config::try_read_config,
    desktop,
    file::{config_dir, data_dir},
    native_messaging, process,
};
use pm_cli::output::Output;
#[cfg(feature = "desktop")]
use pm_desktop::gui;
use std::fs;

fn main() {
    // Before anything reads a secret: every `pm` process may hold one.
    if let Err(error) = process::harden() {
        let message = format!("could not protect this process's memory from inspection: {error}");
        eprintln!("Error: {message}");
        // A GUI launch has no terminal; the native host and helpers keep stderr.
        #[cfg(target_os = "windows")]
        if !native_messaging::invoked_as_legacy_host()
            && desktop::opens_desktop_app(std::env::args_os())
        {
            desktop::show_startup_error(&format!("Password Manager cannot start: {message}"));
        }
        std::process::exit(1);
    }
    if native_messaging::invoked_as_legacy_host() {
        // A browser registered before pm-bridge existed: say how to fix it.
        pm_bridge::refuse_legacy_registration();
        return;
    }
    if std::env::var_os("COMPLETE").is_some() {
        // CompleteEnv modifies its activation environment. Run it while the
        // process is single-threaded, before Tokio or vault/config startup.
        clap_complete::CompleteEnv::with_factory(Cli::command).complete();
    }
    run();
}

fn output_error(cli: &Cli) -> Option<&'static str> {
    match &cli.command {
        Some(CliCommands::Duo {
            command: DuoCommands::Watch {
                interactive: true, ..
            },
        }) if cli.json || cli.quiet => Some(
            "Interactive Duo watch cannot use --json or --quiet; request details must be visible",
        ),
        Some(CliCommands::Duo {
            command: DuoCommands::Approve { .. } | DuoCommands::Deny { .. },
        }) if cli.quiet => Some(
            "Duo decisions cannot use --quiet; request details must be visible before confirmation",
        ),
        _ => None,
    }
}

fn run() {
    let cli = cli_parse();
    if let Some(CliCommands::ClipboardHelper { timeout }) = cli.command.as_ref() {
        if let Err(error) = clipboard::run_helper(*timeout) {
            eprintln!("Clipboard helper failed: {error}");
            std::process::exit(1);
        }
        return;
    }
    let config_path = config_dir();
    let data_path = data_dir();
    if let Err(error) =
        fs::create_dir_all(&config_path).and_then(|_| fs::create_dir_all(&data_path))
    {
        let message = format!("could not create application directories: {error}");
        // Scripts using --json get the same machine-readable failure as elsewhere.
        Output::new(cli.json, cli.quiet).exit_error(&message, 1);
    }
    let config_file = config_path.join("config.toml");
    let output = Output::new(cli.json, cli.quiet);
    pm_cli::prompt::use_stdin(cli.password_stdin);
    if let Some(error) = output_error(&cli) {
        output.exit_error(error, 2);
    }
    if matches!(cli.command, None | Some(CliCommands::Gui { .. })) {
        if cli.json || cli.quiet {
            output.exit_error("The desktop interface does not support --json or --quiet. Choose a CLI command instead.", 2);
        }
        if matches!(
            cli.command,
            Some(CliCommands::Gui {
                install_shortcut: true,
                ..
            })
        ) {
            match desktop::install_shortcut() {
                Ok(path) => {
                    output.print_success(&format!("Installed desktop launcher: {}", path.display()))
                }
                Err(error) => output.exit_error(&error, 1),
            }
            return;
        }
        // A window is already open: bring it forward instead of opening another.
        #[cfg(feature = "desktop")]
        {
            let request = match &cli.command {
                Some(CliCommands::Gui { open: Some(id), .. }) => gui::instance::Request::Open(*id),
                Some(CliCommands::Gui { search: true, .. }) => gui::instance::Request::Search,
                _ => gui::instance::Request::Focus,
            };
            if gui::instance::forward(request) {
                return;
            }
        }
        #[cfg(not(feature = "desktop"))]
        output.exit_error("This build has no desktop interface. Rebuild with the desktop feature, or run pm --help for CLI commands.", 1);
        #[cfg(feature = "desktop")]
        {
            let conf =
                try_read_config(&config_file).unwrap_or_else(|error| output.exit_error(&error, 1));
            let open = match &cli.command {
                Some(CliCommands::Gui { open, .. }) => *open,
                _ => None,
            };
            if let Err(error) =
                gui::run(conf, client::AuthenticatedClient::new().persistent(), open)
            {
                output.exit_error(&error, 1);
            }
            return;
        }
    }
    let conf = match try_read_config(&config_file) {
        Ok(config) => config,
        Err(error) => output.exit_error(&error, 1),
    };
    let mut client = client::AuthenticatedClient::new();
    // Commands do not probe first, so a stopped server surfaces as a failed
    // connect; a busy pipe waits no longer than a probe would.
    client.connect_timeout = client::AuthenticatedClient::probe().connect_timeout;
    let command = cli.command.expect("GUI dispatch handles a missing command");
    // Only the server needs worker threads; a one-request CLI process would
    // otherwise start (and tear down) a thread per core.
    let mut runtime = if matches!(command, CliCommands::Run) {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    runtime
        .enable_all()
        .build()
        .unwrap_or_else(|error| output.exit_error(&format!("could not start runtime: {error}"), 1))
        .block_on(pm_cli::run(command, conf, config_file, client, output));
}
