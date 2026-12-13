//! Common invocations need no definitions for unrelated command trees. Only
//! unambiguous forms are accepted here; every other input uses the full parser,
//! including help, invalid input, and commands carrying user-supplied secrets.
use super::*;
use std::ffi::OsString;

pub(super) fn version(args: &[OsString]) -> Option<clap::Error> {
    if args.len() != 2 || (args[1] != "--version" && args[1] != "-V") {
        return None;
    }
    // Keep Clap's output and broken-pipe handling without building every tool.
    clap::Command::new("pm")
        .version(env!("CARGO_PKG_VERSION"))
        .try_get_matches_from(args)
        .err()
}

fn decimal<T: std::str::FromStr>(value: &std::ffi::OsStr) -> Option<T> {
    let value = value.to_str()?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(super) fn parse(args: &[OsString]) -> Option<Cli> {
    let args = args.get(1..)?;
    // Only these exact shapes, optionally prefixed by one decimal --port,
    // bypass Clap. No flags are inferred or reordered, and no values that
    // look like flags, secrets, help, aliases or option terminators enter it.
    let (port, args) = match args {
        [flag, value, rest @ ..] if flag == "--port" => {
            let port = decimal::<u16>(value)?;
            if port == 0 {
                return None;
            }
            (Some(port), rest)
        }
        _ => (None, args),
    };
    let command = match args {
        [name] if name == "status" => CliCommands::Status,
        [name] if name == "run" => CliCommands::Run,
        [name] if name == "list" => CliCommands::View(ListArgs {
            kind: None,
            totp: false,
            no_totp: false,
            weak: false,
            stale_days: None,
            sort: SortField::Name,
            descending: false,
            tags: Vec::new(),
            favorites: false,
        }),
        [name, flag, value] if name == "get" && flag == "--id" => CliCommands::Get {
            target: EntryArgs {
                item: None,
                id: Some(decimal::<usize>(value)?),
            },
            password_only: false,
            reveal_secrets: false,
            field: None,
            copy: false,
        },
        [name, subcommand] if name == "native-host" && subcommand == "run" => {
            CliCommands::NativeHost {
                command: NativeHostCommands::Run,
            }
        }
        _ => return None,
    };
    Some(Cli {
        port,
        json: false,
        quiet: false,
        password_stdin: false,
        command: Some(command),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn words(args: &[&str]) -> Vec<OsString> {
        std::iter::once("pm")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn exact_common_invocations_match_the_full_parser() {
        let commands: &[&[&str]] = &[
            &["status"],
            &["run"],
            &["list"],
            &["native-host", "run"],
            &["get", "--id", "0"],
            &["get", "--id", "1"],
        ];
        for command in commands {
            for prefix in [&[][..], &["--port", "8787"][..]] {
                let args: Vec<_> = std::iter::once(OsString::from("pm"))
                    .chain(prefix.iter().chain(command.iter()).map(OsString::from))
                    .collect();
                let fast = parse(&args).expect("an allowlisted argv shape");
                let full = Cli::try_parse_from(&args).unwrap();
                assert_eq!(format!("{fast:?}"), format!("{full:?}"), "{args:?}");
            }
        }
    }

    #[test]
    fn numeric_edges_match_the_full_parser_and_invalid_or_richer_inputs_fall_back() {
        for port in [
            "0", "1", "65535", "65536", "+001", "007", " 1", "-1", "1.0", "",
        ] {
            for id in [
                "0",
                "1",
                "+1",
                "-1",
                "18446744073709551615",
                "18446744073709551616",
            ] {
                let args = words(&["--port", port, "get", "--id", id]);
                if let Some(fast) = parse(&args) {
                    let full = Cli::try_parse_from(&args).unwrap();
                    assert_eq!(format!("{fast:?}"), format!("{full:?}"), "{args:?}");
                }
            }
        }
        let fallback: &[&[&str]] = &[
            &[],
            &["--help"],
            &["status", "--help"],
            &["--json", "--quiet", "status"],
            &["--json", "--json", "status"],
            &["status", "extra"],
            &["get"],
            &["get", "--id", "--json", "1"],
            &["get", "--id", "1", "--id", "2"],
            &["get", "--id", "1", "--password-only"],
            &["list", "--sort", "id"],
            &["--port", "1", "--port", "2", "status"],
            &["native-host"],
            &["native-host", "install"],
            &["--", "status"],
            &["--port=7878", "status"],
            &["--json", "status"],
            &["--quiet", "list"],
            &["--password-stdin", "get", "--id", "1"],
            &["view"],
            &["ls"],
            &["status", "--port", "7878"],
        ];
        for args in fallback {
            let args = words(args);
            assert!(parse(&args).is_none(), "{args:?}");
            let through_fallback = parse(&args)
                .map(Ok)
                .unwrap_or_else(|| Cli::try_parse_from(&args));
            let reference = Cli::try_parse_from(&args);
            match (through_fallback, reference) {
                (Err(actual), Err(expected)) => {
                    assert_eq!(actual.exit_code(), expected.exit_code(), "{args:?}");
                    assert_eq!(actual.use_stderr(), expected.use_stderr(), "{args:?}");
                    assert_eq!(actual.to_string(), expected.to_string(), "{args:?}");
                }
                (Ok(actual), Ok(expected)) => {
                    assert_eq!(format!("{actual:?}"), format!("{expected:?}"))
                }
                _ => panic!("different parse outcome: {args:?}"),
            }
        }
    }

    #[test]
    fn version_output_and_exit_behavior_match_clap() {
        for program in ["pm", "renamed-pm"] {
            for flag in ["--version", "-V"] {
                let args = [OsString::from(program), OsString::from(flag)];
                let fast = version(&args).unwrap();
                let full = Cli::try_parse_from(&args).unwrap_err();
                assert_eq!(fast.to_string(), full.to_string());
                assert_eq!(fast.exit_code(), full.exit_code());
                assert_eq!(fast.use_stderr(), full.use_stderr());
            }
        }
        assert!(version(&words(&["--version", "extra"])).is_none());
    }
}
