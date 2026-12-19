use clap::CommandFactory;
use password_manager::{
    cli::{Cli, CliCommands, DuoCommands, NativeHostCommands, cli_parse},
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
        if !native_messaging::invoked_directly()
            && desktop::opens_desktop_app(std::env::args_os().skip(1))
        {
            desktop::show_startup_error(&format!("Password Manager cannot start: {message}"));
        }
        std::process::exit(1);
    }
    let invoked_as_native_host = native_messaging::invoked_directly();
    if !invoked_as_native_host && std::env::var_os("COMPLETE").is_some() {
        // CompleteEnv modifies its activation environment. Run it while the
        // process is single-threaded, before Tokio or vault/config startup.
        clap_complete::CompleteEnv::with_factory(Cli::command).complete();
    }
    run(invoked_as_native_host);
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

fn run(invoked_as_native_host: bool) {
    let cli = (!invoked_as_native_host).then(cli_parse);
    if let Some(CliCommands::ClipboardHelper { timeout }) =
        cli.as_ref().and_then(|cli| cli.command.as_ref())
    {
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
        match cli.as_ref() {
            Some(cli) => Output::new(cli.json, cli.quiet).exit_error(&message, 1),
            None => {
                eprintln!("Error: {message}");
                std::process::exit(1);
            }
        }
    }
    let config_file = config_path.join("config.toml");
    if invoked_as_native_host {
        let conf = match try_read_config(&config_file) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("Native messaging host error: {error}");
                std::process::exit(1);
            }
        };
        let client = client::AuthenticatedClient::new(conf.server.port);
        if let Err(error) = native_messaging::run(&client) {
            eprintln!("Native messaging host error: {error}");
            std::process::exit(1);
        }
        return;
    }
    let cli = cli.expect("native host returned before CLI dispatch");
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
            let port = cli.port.unwrap_or(conf.server.port);
            let open = match &cli.command {
                Some(CliCommands::Gui { open, .. }) => *open,
                _ => None,
            };
            if let Err(error) = gui::run(
                conf,
                client::AuthenticatedClient::new(port).persistent(),
                open,
            ) {
                output.exit_error(&error, 1);
            }
            return;
        }
    }
    let conf = match try_read_config(&config_file) {
        Ok(config) => config,
        Err(error) => output.exit_error(&error, 1),
    };
    let port = cli.port.unwrap_or(conf.server.port);
    let mut client = client::AuthenticatedClient::new(port);
    // Commands no longer probe first, so a stopped server surfaces as a failed
    // connect. Windows retries refused loopback connects for about two
    // seconds; keep the former probe's bound on that wait.
    client.connect_timeout = client::AuthenticatedClient::probe(port).connect_timeout;
    let command = cli.command.expect("GUI dispatch handles a missing command");
    // Native messaging uses the blocking authenticated client and its own
    // reader thread. Like an installed native-host entry point, it needs no
    // async runtime or reactor for the lifetime of the browser lane.
    if matches!(
        command,
        CliCommands::NativeHost {
            command: NativeHostCommands::Run
        }
    ) {
        if let Err(error) = native_messaging::run(&client) {
            output.exit_error(&format!("Native messaging host error: {error}"), 1);
        }
        return;
    }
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
