use std::{
    io::{Read, Seek},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

trait CommandTimeout {
    fn spawn_timeout(&mut self, context: &str) -> Child;
    fn output_timeout(&mut self, context: &str) -> Output;
}

impl CommandTimeout for Command {
    fn spawn_timeout(&mut self, context: &str) -> Child {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.spawn() {
                Ok(child) => return child,
                // A parallel fork can briefly retain the writable descriptor
                // of a freshly copied executable until its own exec closes it.
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(error) => panic!("could not start {context}: {error}"),
            }
        }
    }

    fn output_timeout(&mut self, context: &str) -> Output {
        // A detached descendant can keep inherited stdout/stderr handles alive
        // after the launcher exits (notably on Windows). File captures let us
        // collect the launcher's output without waiting for pipe EOF.
        let mut stdout = tempfile::tempfile().expect("could not create stdout capture");
        let mut stderr = tempfile::tempfile().expect("could not create stderr capture");
        let mut child = self
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout.try_clone().unwrap()))
            .stderr(Stdio::from(stderr.try_clone().unwrap()))
            .spawn_timeout(context);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    stdout.rewind().unwrap();
                    stderr.rewind().unwrap();
                    let mut captured_stdout = Vec::new();
                    let mut captured_stderr = Vec::new();
                    stdout.read_to_end(&mut captured_stdout).unwrap();
                    stderr.read_to_end(&mut captured_stderr).unwrap();
                    return Output {
                        status,
                        stdout: captured_stdout,
                        stderr: captured_stderr,
                    };
                }
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(25));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("{context} did not exit within 20 seconds");
                }
                Err(error) => panic!("could not wait for {context}: {error}"),
            }
        }
    }
}

#[track_caller]
fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "command failed ({}):\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn pm() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pm"))
}

fn isolated_pm(root: &Path) -> Command {
    let mut command = pm();
    command
        .current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("PM_CONFIG_DIR", root.join("config"))
        .env("PM_DATA_DIR", root.join("data"))
        .env_remove("COMPLETE");
    command
}

fn run(root: &Path, args: &[&str]) -> Output {
    isolated_pm(root)
        .args(args)
        .output_timeout(&format!("pm {}", args.join(" ")))
}

/// Whether a server ever ran for this profile: it creates the lock file
/// before it binds its endpoint.
fn server_started(root: &Path) -> bool {
    root.join("data")
        .join(pm_service::file::SERVER_LOCK_FILE)
        .exists()
}

#[test]
#[cfg(target_os = "linux")]
fn failed_human_output_is_reported_with_a_nonzero_exit() {
    let root = tempfile::tempdir().unwrap();
    let output = isolated_pm(root.path())
        .args(["genpass", "--no-copy", "--no-stats"])
        .stdout(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("could not write command output"));
}

#[test]
#[cfg(unix)]
fn human_and_json_output_close_cleanly_when_the_reader_closes() {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let root = tempfile::tempdir().unwrap();
    for (args, expected_code) in [
        (vec!["vaults", "--json"], 0),
        (vec!["genpass", "--json", "--no-copy", "--no-stats"], 0),
        (vec!["genpass", "--no-copy", "--no-stats"], 0),
        (vec!["genpass", "--json", "--length", "0"], 2),
    ] {
        let (writer, reader) = UnixStream::pair().unwrap();
        drop(reader);
        let output = isolated_pm(root.path())
            .args(args)
            .stdout(Stdio::from(OwnedFd::from(writer)))
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn json_argument_errors_are_structured_without_echoing_rejected_values() {
    let root = tempfile::tempdir().unwrap();
    for args in [
        vec!["--json", "genpass", "--length", "0"],
        vec!["genpass", "--json", "--length", "synthetic-private-value"],
    ] {
        let output = isolated_pm(root.path())
            .args(args)
            .output_timeout("JSON argument error");
        assert_eq!(output.status.code(), Some(2));
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["ok"], false);
        assert_eq!(result["code"], 2);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-private-value"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn desktop_dispatch_rejects_script_output_flags_without_starting_a_server() {
    let root = tempfile::tempdir().unwrap();
    for args in [
        &["--json"][..],
        &["--json", "gui"][..],
        &["--quiet", "gui"][..],
    ] {
        let output = run(root.path(), args);
        assert_eq!(output.status.code(), Some(2));
        let message = if args[0] == "--json" {
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            value["error"].as_str().unwrap().to_owned()
        } else {
            String::from_utf8(output.stderr).unwrap()
        };
        assert!(message.contains("desktop interface"), "{message}");
    }
    assert!(!server_started(root.path()));
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_dispatch_without_a_display_has_an_actionable_error() {
    let root = tempfile::tempdir().unwrap();
    for args in [vec![], vec!["gui"]] {
        let output = isolated_pm(root.path())
            .args(args)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output_timeout("headless desktop dispatch");
        assert!(!output.status.success());
        let message = String::from_utf8(output.stderr).unwrap();
        #[cfg(feature = "desktop")]
        assert!(message.contains("No desktop display"), "{message}");
        #[cfg(not(feature = "desktop"))]
        assert!(message.contains("no desktop interface"), "{message}");
        assert!(message.contains("pm --help"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_shortcut_targets_the_same_binary_and_never_starts_the_server() {
    let root = tempfile::tempdir().unwrap();
    let output = isolated_pm(root.path())
        .args(["gui", "--install-shortcut"])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output_timeout("desktop shortcut install");
    assert_success(&output);
    let launcher = std::fs::read_to_string(
        root.path()
            .join("data/applications/com.passwordmanager.Pm.desktop"),
    )
    .unwrap();
    assert!(launcher.contains("Terminal=false\n"));
    assert!(launcher.contains("Icon=com.passwordmanager.Pm\n"));
    assert_eq!(
        std::fs::read(
            root.path()
                .join("data/icons/hicolor/scalable/apps/com.passwordmanager.Pm.svg")
        )
        .unwrap(),
        include_bytes!("../assets/password-manager.svg")
    );
    assert!(launcher.contains("Exec=\""));
    assert!(launcher.contains("pm\"\n"));
    assert!(!server_started(root.path()));
}

#[test]
fn duo_interaction_requires_a_terminal_and_visible_request_review() {
    let root = tempfile::tempdir().unwrap();
    for args in [
        &["--json", "duo", "watch", "--id", "1", "--interactive"][..],
        &["--quiet", "duo", "watch", "--id", "1", "--interactive"][..],
        &["--quiet", "duo", "approve", "--id", "1"][..],
        &["--quiet", "duo", "deny", "--id", "1"][..],
    ] {
        let output = run(root.path(), args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let message = if args[0] == "--json" {
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            value["error"].as_str().unwrap().to_owned()
        } else {
            String::from_utf8(output.stderr).unwrap()
        };
        assert!(
            message.contains("request details must be visible"),
            "{args:?}: {message}"
        );
    }
    let _server = ServerGuard::start(root.path());
    // A successful start already verifies the authenticated server is ready.
    for args in [
        vec!["duo", "watch", "--id", "1", "--interactive"],
        vec!["duo", "approve", "--id", "1"],
        vec!["duo", "deny", "--id", "1"],
        vec!["--json", "duo", "approve", "--id", "1"],
        vec!["--json", "duo", "deny", "--id", "1"],
    ] {
        let output = run(root.path(), &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let error = if args[0] == "--json" {
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            value["error"].as_str().unwrap().to_owned()
        } else {
            String::from_utf8(output.stderr).unwrap()
        };
        assert!(error.contains("terminal"), "{args:?}: {error}");
        assert!(!error.contains("connect"), "{args:?}: {error}");
    }
    let requests = run(root.path(), &["--quiet", "duo", "requests", "--id", "1"]);
    assert_eq!(requests.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&requests.stderr).contains("pm unlock"));
}

#[test]
fn dynamic_completion_registration_skips_application_initialization() {
    let root = tempfile::tempdir().unwrap();
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let output = isolated_pm(root.path())
            .env("COMPLETE", shell)
            .output_timeout("dynamic completion registration");
        assert_success(&output);
        let script = String::from_utf8(output.stdout).unwrap();
        assert!(script.contains("COMPLETE"));
        assert!(script.contains("pm"));
        assert!(output.stderr.is_empty());
    }
    assert!(!root.path().join("config").exists());
    assert!(!root.path().join("data").exists());
}

#[test]
fn dynamic_completion_reads_current_cli_without_running_commands_or_loading_config() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    std::fs::create_dir(&config).unwrap();
    let malformed = "synthetic intentionally invalid TOML [";
    std::fs::write(config.join("config.toml"), malformed).unwrap();
    for (words, expected) in [
        (
            vec!["pm", "duo", ""],
            vec!["enroll", "requests", "watch", "approve", "deny", "remove"],
        ),
        (
            vec!["pm", "duo", "watch", "--"],
            vec!["--interval", "--notify", "--interactive", "--id"],
        ),
        (vec!["pm", "duo", "approve", "--"], vec!["--request"]),
        (
            vec!["pm", "duo", "enroll", "--mode", ""],
            vec!["hotp", "totp"],
        ),
        (
            vec!["pm", "totp", "duo", "--mode", ""],
            vec!["hotp", "totp"],
        ),
        (
            vec!["pm", "totp", "show", "--"],
            vec!["--watch", "--copy", "--copy-time", "--id"],
        ),
    ] {
        let output = isolated_pm(root.path())
            .env("COMPLETE", "bash")
            .env("_CLAP_COMPLETE_INDEX", (words.len() - 1).to_string())
            .env("_CLAP_IFS", "\n")
            .args(["--"])
            .args(&words)
            .output_timeout("dynamic completion query");
        assert_success(&output);
        assert!(output.stderr.is_empty());
        let suggestions = String::from_utf8(output.stdout).unwrap();
        for candidate in expected {
            assert!(
                suggestions.lines().any(|line| line.trim_end() == candidate),
                "{candidate}: {suggestions}"
            );
        }
    }
    assert!(!root.path().join("data").exists());
    assert_eq!(
        std::fs::read_to_string(config.join("config.toml")).unwrap(),
        malformed
    );
}

#[test]
fn dynamic_completion_suggests_file_paths() {
    let root = tempfile::tempdir().unwrap();
    let files = root.path().join("files with spaces");
    std::fs::create_dir(&files).unwrap();
    std::fs::write(files.join("vault key.key"), "synthetic test key").unwrap();
    std::fs::create_dir(files.join("vault keys")).unwrap();

    let check = |args: &[&str], prefix: &Path| {
        let partial = prefix.join("vault");
        let mut words = vec![std::ffi::OsString::from("pm")];
        words.extend(args.iter().map(std::ffi::OsString::from));
        words.push(partial.into_os_string());
        let output = isolated_pm(root.path())
            .env("USERPROFILE", root.path())
            .env("COMPLETE", "bash")
            .env("_CLAP_COMPLETE_INDEX", (words.len() - 1).to_string())
            .env("_CLAP_IFS", "\n")
            .args(["--"])
            .args(&words)
            .output_timeout(&format!("file path completion query: {words:?}"));
        assert!(output.status.success(), "{words:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{words:?}: {output:?}");
        let suggestions = String::from_utf8(output.stdout).unwrap();
        for expected in [
            prefix.join("vault key.key"),
            prefix.join("vault keys").join(""),
        ] {
            assert!(
                suggestions
                    .lines()
                    .any(|line| line == expected.to_string_lossy()),
                "{words:?}: missing {expected:?} in {suggestions:?}"
            );
        }
    };

    for args in [
        vec!["unlock", "--key"],
        vec!["new", "--key"],
        vec!["rekey", "--key"],
        vec!["vaults", "delete", "--key"],
        vec!["import", "--path"],
        vec!["import", "--new", "--key"],
        vec!["export", "--path"],
        vec!["backup", "create", "--path"],
        vec!["backup", "create", "--key"],
        vec!["backup", "restore", "--path"],
        vec!["backup", "restore", "--key"],
        vec!["completions", "bash", "--output"],
    ] {
        check(&args, Path::new("files with spaces"));
    }
    // All flags use the same FilePath completer; exercise prefix expansion
    // once rather than repeating the generic prefix matrix for every flag.
    for prefix in [Path::new("~").join("files with spaces"), files] {
        check(&["unlock", "--key"], &prefix);
    }
    assert!(!root.path().join("config").exists());
    assert!(!root.path().join("data").exists());
}

#[test]
fn disabled_dynamic_completion_preserves_normal_cli_help() {
    let root = tempfile::tempdir().unwrap();
    let baseline = isolated_pm(root.path())
        .args(["duo", "--help"])
        .output_timeout("CLI help without completion activation");
    assert_success(&baseline);
    assert!(String::from_utf8_lossy(&baseline.stdout).contains("Usage:"));
    assert!(baseline.stderr.is_empty());
    for value in ["", "0"] {
        let output = isolated_pm(root.path())
            .env("COMPLETE", value)
            .args(["duo", "--help"])
            .output_timeout("ordinary CLI help");
        assert_success(&output);
        // Clap uses the executable's actual name, including .exe on Windows.
        // Disabled completion must preserve the ordinary help on each platform.
        assert_eq!(output.stdout, baseline.stdout);
        assert_eq!(output.stderr, baseline.stderr);
        assert!(!root.path().join("data").exists());
    }
}

/// The browser's registered native host: the bridge, not `pm`.
const BRIDGE: &str = if cfg!(windows) {
    "pm-bridge.exe"
} else {
    "pm-bridge"
};

#[test]
fn native_host_updates_are_explicit_and_preserve_browser_manifests() {
    let root = tempfile::tempdir().unwrap();
    let missing = run(root.path(), &["native-host", "update"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("install first"));
    let host_dir = root.path().join("data/native-messaging");
    std::fs::create_dir_all(&host_dir).unwrap();
    let host = host_dir.join(BRIDGE);
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.path().join("old-pm"), &host).unwrap();
    #[cfg(windows)]
    std::fs::write(&host, b"old executable").unwrap();
    let manifest = host_dir.join("com.myproject.password_manager.json");
    let original = br#"{"allowed_origins":["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"],"path":"existing-host"}"#;
    std::fs::write(&manifest, original).unwrap();
    for _ in 0..2 {
        let output = run(root.path(), &["native-host", "update"]);
        assert_success(&output);
        assert_eq!(std::fs::read(&manifest).unwrap(), original);
        // The registration names the bridge built beside this pm.
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(&host).unwrap(),
            std::fs::canonicalize(env!("CARGO_BIN_EXE_pm-bridge")).unwrap()
        );
        #[cfg(windows)]
        {
            assert_eq!(
                std::fs::read(&host).unwrap(),
                std::fs::read(env!("CARGO_BIN_EXE_pm-bridge")).unwrap()
            );
            let desktop: std::path::PathBuf = serde_json::from_slice(
                &std::fs::read(host_dir.join("desktop-executable.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(
                desktop,
                std::fs::canonicalize(env!("CARGO_BIN_EXE_pm")).unwrap()
            );
        }
    }
    #[cfg(unix)]
    {
        std::fs::remove_file(&host).unwrap();
        std::fs::write(&host, b"unrelated executable").unwrap();
        assert!(
            !run(root.path(), &["native-host", "update"])
                .status
                .success()
        );
        assert_eq!(std::fs::read(&host).unwrap(), b"unrelated executable");
    }
}

#[test]
fn running_native_host_does_not_lock_the_build_executables() {
    use std::io::Write;

    let root = tempfile::tempdir().unwrap();
    let build_binary = root
        .path()
        .join(if cfg!(windows) { "pm.exe" } else { "pm" });
    std::fs::copy(env!("CARGO_BIN_EXE_pm"), &build_binary).unwrap();
    // `pm native-host update` registers the bridge built beside it.
    let build_bridge = root.path().join(BRIDGE);
    std::fs::copy(env!("CARGO_BIN_EXE_pm-bridge"), &build_bridge).unwrap();
    let host_dir = root.path().join("data/native-messaging");
    std::fs::create_dir_all(&host_dir).unwrap();
    let host = host_dir.join(BRIDGE);
    #[cfg(windows)]
    std::fs::write(&host, b"old launcher").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.path().join("old-pm"), &host).unwrap();
    let updated = Command::new(&build_binary)
        .env("PM_CONFIG_DIR", root.path().join("config"))
        .env("PM_DATA_DIR", root.path().join("data"))
        .args(["native-host", "update"])
        .output_timeout("update native host from build executable");
    assert_success(&updated);

    let mut child = Command::new(&host)
        .env("PM_CONFIG_DIR", root.path().join("config"))
        .env("PM_DATA_DIR", root.path().join("data"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn_timeout("run native host from copied build executable");
    let mut stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        let result = (|| {
            let mut header = [0; 4];
            stdout.read_exact(&mut header)?;
            let length = u32::from_ne_bytes(header) as usize;
            if length > 1024 * 1024 {
                return Err(std::io::Error::other("oversized native response"));
            }
            let mut response = vec![0; length];
            stdout.read_exact(&mut response)?;
            Ok(response)
        })();
        let _ = sender.send(result);
    });
    // Wait for a response so the host is definitely running, then keep its
    // stdin open to reproduce the browser's persistent native connection.
    let request = br#"{"id":1,"action":"status"}"#;
    let sent = child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&(request.len() as u32).to_ne_bytes())
        .and_then(|_| child.stdin.as_mut().unwrap().write_all(request));
    let response = receiver.recv_timeout(Duration::from_secs(10));
    // Rebuilding replaces both executables while the browser's bridge runs.
    let rebuilt = std::fs::remove_file(&build_binary)
        .and_then(|_| std::fs::copy(env!("CARGO_BIN_EXE_pm"), &build_binary))
        .and_then(|_| std::fs::remove_file(&build_bridge))
        .and_then(|_| std::fs::copy(env!("CARGO_BIN_EXE_pm-bridge"), &build_bridge));
    let still_running = child.try_wait();
    let _ = child.kill();
    let _ = child.wait();
    reader.join().unwrap();

    sent.unwrap();
    let response: serde_json::Value = serde_json::from_slice(&response.unwrap().unwrap()).unwrap();
    assert_eq!(response["id"], 1);
    assert_eq!(response["success"], false);
    assert!(still_running.unwrap().is_none());
    rebuilt.expect("a running browser bridge must allow replacing the build executables");
}

struct ServerGuard {
    root: PathBuf,
    active: bool,
}

impl ServerGuard {
    fn start(root: &Path) -> Self {
        let output = run(root, &["start"]);
        assert!(output.status.success(), "pm start failed: {output:?}");
        Self {
            root: root.into(),
            active: true,
        }
    }
}

// Each caller still owns its temporary home and server guard. A setup failure
// therefore stops that server before the caller's temporary directory is removed.
fn create_unlocked_key_vault(root: &Path, timeout: Option<u64>) -> PathBuf {
    let key = root.join("vault.key");
    for action in ["new", "unlock"] {
        let mut command = isolated_pm(root);
        command.args([action]);
        if action == "new" {
            command.arg("--locked");
        }
        command.arg("--key").arg(&key);
        if action == "unlock"
            && let Some(seconds) = timeout
        {
            command.args(["--timeout", &seconds.to_string()]);
        }
        let output = command.output_timeout(&format!("key-vault fixture {action}"));
        assert!(
            output.status.success(),
            "key-vault fixture {action}: {output:?}"
        );
    }
    key
}

#[test]
fn kill_exits_during_stalled_cloud_headers_and_body() {
    use std::io::Write;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };

    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    struct Stop(Arc<AtomicBool>);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    for partial_body in [false, true] {
        let root = tempfile::tempdir().unwrap();
        assert!(run(root.path(), &["config"]).status.success());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let config_path = root.path().join("config/config.toml");
        let mut config: toml::Value =
            toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        config["sync"]["server_url"] = toml::Value::String(url);
        std::fs::write(config_path, toml::to_string(&config).unwrap()).unwrap();
        std::fs::write(root.path().join("config/sync-token"), "ab".repeat(32)).unwrap();
        let stopping = Arc::new(AtomicBool::new(false));
        let _stop = Stop(stopping.clone());
        let mock_stop = stopping.clone();
        let (received, requests) = mpsc::channel();
        let mock = thread::spawn(move || {
            let mut connections = Vec::new();
            while !mock_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let stop = mock_stop.clone();
                        let received = received.clone();
                        connections.push(thread::spawn(move || {
                            // Windows and macOS sockets inherit the listener's
                            // non-blocking mode; a read before the request bytes
                            // arrive would fail with WouldBlock and drop them.
                            stream.set_nonblocking(false).unwrap();
                            stream
                                .set_read_timeout(Some(Duration::from_secs(5)))
                                .unwrap();
                            let mut header = Vec::new();
                            let mut byte = [0];
                            while header.len() < 16 * 1024 && !header.ends_with(b"\r\n\r\n") {
                                if stream.read_exact(&mut byte).is_err() {
                                    return;
                                }
                                header.push(byte[0]);
                            }
                            if header.starts_with(b"GET /v1/vaults ") {
                                if partial_body {
                                    stream
                                        .write_all(
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n[",
                                        )
                                        .unwrap();
                                }
                                let _ = received.send(());
                            }
                            // Hold both foreground requests and waiting downloads
                            // open until the server has actually exited.
                            while !stop.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_millis(10));
                            }
                        }));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("mock accept failed: {error}"),
                }
            }
            for connection in connections {
                connection.join().unwrap();
            }
        });
        let mut server = Process(
            isolated_pm(root.path())
                .args(["run"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn_timeout("test server"),
        );
        let ready = Instant::now() + Duration::from_secs(10);
        while !run(root.path(), &["status"]).status.success() {
            assert!(Instant::now() < ready, "server startup timed out");
            thread::sleep(Duration::from_millis(25));
        }
        let mut sync = Process(
            isolated_pm(root.path())
                .args(["sync", "vaults"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn_timeout("stalled sync"),
        );
        requests
            .recv_timeout(Duration::from_secs(10))
            .expect("cloud request did not start");
        let before_kill = Instant::now();
        let killed = run(root.path(), &["kill"]);
        assert_success(&killed);
        #[cfg(target_os = "windows")]
        assert!(
            server.0.try_wait().unwrap().is_some(),
            "kill must wait for process exit"
        );
        let deadline = before_kill + Duration::from_secs(5);
        while server.0.try_wait().unwrap().is_none() {
            assert!(
                Instant::now() < deadline,
                "shutdown waited for stalled cloud I/O"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(before_kill.elapsed() < Duration::from_secs(5));
        let _ = sync.0.wait();
        stopping.store(true, Ordering::Release);
        mock.join().unwrap();
    }
}

#[test]
fn a_second_server_cannot_share_a_data_directory_or_its_endpoint() {
    let root = tempfile::tempdir().unwrap();
    let _first = ServerGuard::start(root.path());
    // Starting again finds the running server; a second `run` cannot take
    // the directory lock (`instance_lock.rs`) and says one is running.
    assert!(run(root.path(), &["start"]).status.success());
    let second = run(root.path(), &["run"]);
    assert!(second.status.success(), "{second:?}");
    assert!(String::from_utf8_lossy(&second.stdout).contains("already running"));
    // The refused server never touched the endpoint the first one serves.
    assert!(run(root.path(), &["status"]).status.success());

    // Another data directory has its own endpoint, so both run at once.
    let independent = tempfile::tempdir().unwrap();
    let _second = ServerGuard::start(independent.path());
    assert!(run(independent.path(), &["status"]).status.success());
    assert!(run(root.path(), &["status"]).status.success());
}

#[test]
fn file_commands_resolve_client_paths_and_preserve_application_files() {
    let root = tempfile::tempdir().unwrap();
    let server_directory = root.path().join("server");
    let client_directory = root.path().join("client");
    std::fs::create_dir(&server_directory).unwrap();
    std::fs::create_dir(&client_directory).unwrap();
    let started = isolated_pm(root.path())
        .current_dir(&server_directory)
        .args(["start"])
        .output_timeout("start in another directory");
    assert_success(&started);
    let _server = ServerGuard {
        root: root.path().into(),
        active: true,
    };
    let key = create_unlocked_key_vault(root.path(), None);
    std::fs::write(client_directory.join("import.json"),
        r#"[{"name":"Synthetic account","username":"alice","password":"synthetic-secret","url":"https://example.com"}]"#).unwrap();
    let from_client = |args: &[&str]| {
        isolated_pm(root.path())
            .current_dir(&client_directory)
            .args(args)
            .output_timeout("client file command")
    };
    for args in [
        vec!["import", "--path", "import.json", "--preview"],
        vec!["import", "--path", "import.json"],
        vec!["export", "--path", "export.json", "--yes"],
        vec!["export", "--path", "export.json", "--force", "--yes"],
        vec![
            "backup",
            "create",
            "--path",
            "vault.pmbackup",
            "--key",
            key.to_str().unwrap(),
        ],
    ] {
        let result = from_client(&args);
        assert!(result.status.success(), "{args:?}: {result:?}");
    }
    let exported: serde_json::Value =
        serde_json::from_slice(&std::fs::read(client_directory.join("export.json")).unwrap())
            .unwrap();
    assert_eq!(exported["items"][0]["password"], "synthetic-secret");
    assert!(client_directory.join("vault.pmbackup").is_file());
    assert!(!server_directory.join("export.json").exists());
    assert!(!server_directory.join("vault.pmbackup").exists());
    assert_protected_output_destinations(root.path(), &key);
    assert!(run(root.path(), &["lock"]).status.success());
    let restored = from_client(&[
        "--json",
        "backup",
        "restore",
        "--path",
        "vault.pmbackup",
        "--key",
        key.to_str().unwrap(),
    ]);
    assert_success(&restored);
    let receipt: serde_json::Value = serde_json::from_slice(&restored.stdout).unwrap();
    let restored_id = receipt["data"]["vaultFile"].as_str().unwrap();
    assert!(
        run(
            root.path(),
            &[
                "unlock",
                "--vault-file",
                restored_id,
                "--key",
                key.to_str().unwrap()
            ]
        )
        .status
        .success()
    );
    let secret = run(root.path(), &["get", "--id", "1", "--password-only"]);
    assert_success(&secret);
    assert_eq!(
        String::from_utf8_lossy(&secret.stdout).trim(),
        "synthetic-secret"
    );
}

fn assert_protected_output_destinations(root: &Path, key: &Path) {
    let vault = std::fs::read_dir(root.join("data"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "enc"))
        .unwrap();
    let other_vault = root.join("data/other.enc");
    std::fs::copy(&vault, &other_vault).unwrap();
    let destinations = vec![
        vault.clone(),
        other_vault,
        root.join("data/server.lock"),
        root.join("config/config.toml"),
    ];
    #[cfg(unix)]
    let destinations = {
        let mut destinations = destinations;
        use std::os::unix::fs::symlink;
        let alias = root.join("vault-alias.json");
        symlink(&vault, &alias).unwrap();
        destinations.push(alias);
        let linked_directory = root.join("linked-data");
        symlink(root.join("data"), &linked_directory).unwrap();
        destinations.push(linked_directory.join(pm_service::file::SERVER_LOCK_FILE));
        destinations
    };
    for path in destinations {
        // Windows byte-range locks can reject reads of the lock file itself.
        let original = (!path.ends_with("server.lock")).then(|| std::fs::read(&path).unwrap());
        let original_size = std::fs::metadata(&path).unwrap().len();
        for command in [vec!["export", "--yes"], vec!["backup", "create"]] {
            let mut args = command;
            args.extend(["--path", path.to_str().unwrap(), "--force"]);
            if args[0] == "backup" {
                args.extend(["--key", key.to_str().unwrap()]);
            }
            let result = run(root, &args);
            assert!(!result.status.success(), "{args:?}: {result:?}");
            assert_eq!(std::fs::metadata(&path).unwrap().len(), original_size);
            if let Some(original) = &original {
                assert_eq!(std::fs::read(&path).unwrap(), *original);
            }
            assert!(run(root, &["status"]).status.success());
        }
    }
    for path in [
        root.join("data/new-export.json"),
        root.join("config/new-export.json"),
    ] {
        let result = run(root, &["export", "--yes", "--path", path.to_str().unwrap()]);
        assert!(!result.status.success(), "{result:?}");
        assert!(!path.exists());
    }
    assert!(run(root, &["lock"]).status.success());
    let result = run(
        root,
        &[
            "unlock",
            "--key",
            key.to_str().unwrap(),
            "--vault-file",
            vault.file_name().unwrap().to_str().unwrap(),
        ],
    );
    assert_success(&result);
}

#[test]
fn imported_terminal_controls_are_escaped_without_changing_secrets_or_exports() {
    let root = tempfile::tempdir().unwrap();
    let _server = ServerGuard::start(root.path());
    let _key = create_unlocked_key_vault(root.path(), Some(0));
    let name = "Synthetic\x1b]52;c;c3ludGhldGlj\x07\nForged row";
    let secret = "raw\x1b[2Jsecret";
    let path = root.path().join("import.csv");
    let mut writer = csv::Writer::from_path(&path).unwrap();
    writer
        .write_record(["name", "username", "password", "url"])
        .unwrap();
    writer
        .write_record([name, "alice", secret, "https://example.com"])
        .unwrap();
    writer.flush().unwrap();
    assert!(
        run(root.path(), &["import", "--path", path.to_str().unwrap()])
            .status
            .success()
    );
    for args in [
        vec!["view"],
        vec!["search", "--name", "Synthetic"],
        vec!["audit", "--require-totp"],
    ] {
        let result = run(root.path(), &args);
        assert_success(&result);
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(!text.contains(['\x1b', '\x07', '\u{009b}']));
        assert!(text.contains("\\u{1b}]52;"));
        // Lists shorten long names (`pm get` shows them whole); the escaping stays visible.
        assert!(
            // Long names are shortened (ASCII "..." in a pipe); the escaping stays visible.
            text.contains("\\nForged row") || text.contains("..."),
            "{text}"
        );
        assert!(!text.contains("Some("));
        if args[0] != "audit" {
            // One aligned line per item: type, username, first website (ASCII in a pipe).
            assert!(
                text.contains("Login - alice - https://example.com"),
                "{text}"
            );
        }
    }
    let result = run(root.path(), &["get", "--id", "1", "--password-only"]);
    assert_success(&result);
    assert_eq!(result.stdout, secret.as_bytes());
    let export = root.path().join("export.csv");
    assert!(
        run(
            root.path(),
            &["export", "--yes", "--path", export.to_str().unwrap()]
        )
        .status
        .success()
    );
    let records = csv::Reader::from_path(export)
        .unwrap()
        .records()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(&records[0][1], name);
    assert_eq!(&records[0][3], secret);
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = run(&self.root, &["kill"]);
        }
    }
}

#[test]
fn config_and_completion_commands_persist_in_an_isolated_home() {
    let root = tempfile::tempdir().unwrap();
    let updated = isolated_pm(root.path())
        .args(["config", "--length", "24", "--copy", "false"])
        .output()
        .unwrap();
    assert_success(&updated);

    let displayed = isolated_pm(root.path())
        .args(["--json", "config"])
        .output()
        .unwrap();
    assert_success(&displayed);
    let json: serde_json::Value = serde_json::from_slice(&displayed.stdout).unwrap();
    assert_eq!(json["data"]["genpass"]["length"], 24);
    assert_eq!(json["data"]["genpass"]["copy"], false);
    assert!(json["data"]["server"].get("port").is_none());

    let completion = root.path().join("pm.bash");
    let generated = isolated_pm(root.path())
        .args(["completions", "bash", "--output"])
        .arg(&completion)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{:?}: {}",
        generated.status,
        String::from_utf8_lossy(&generated.stderr)
    );
    assert!(std::fs::read_to_string(completion).unwrap().contains("_pm"));
}

#[test]
fn machine_readable_secrets_preserve_whitespace_empty_values_and_unicode() {
    let root = tempfile::tempdir().unwrap();
    let _server = ServerGuard::start(root.path());
    let _key = create_unlocked_key_vault(root.path(), None);
    let secrets = ["  padded  ", "", "\n\n", "private key\r\n\r\n", "🔐\t\0 "];
    let items = secrets
        .iter()
        .enumerate()
        .map(|(index, secret)| {
            serde_json::json!({
                "name": format!("Exact {index}"), "password": secret,
                "fields": [{ "name": "payload", "value": secret, "secret": true }]
            })
        })
        .collect::<Vec<_>>();
    let input = root.path().join("secrets.json");
    std::fs::write(&input, serde_json::to_vec(&items).unwrap()).unwrap();
    let imported = run(root.path(), &["import", "--path", input.to_str().unwrap()]);
    assert_success(&imported);
    for (index, secret) in secrets.iter().enumerate() {
        let id = (index + 1).to_string();
        for selector in [vec!["--password-only"], vec!["--field", "payload"]] {
            let mut args = vec!["get", "--id", &id];
            args.extend(selector);
            let raw = run(root.path(), &args);
            assert_success(&raw);
            assert_eq!(raw.stdout, secret.as_bytes());
            args.insert(0, "--json");
            let structured = run(root.path(), &args);
            assert_success(&structured);
            let data: serde_json::Value = serde_json::from_slice(&structured.stdout).unwrap();
            assert_eq!(data["data"], *secret);
        }
    }
}

#[test]
fn totp_watch_refreshes_codes_and_stops_when_the_vault_locks() {
    let root = tempfile::tempdir().unwrap();
    let _server = ServerGuard::start(root.path());
    create_unlocked_key_vault(root.path(), None);
    let input = root.path().join("otp.json");
    std::fs::write(
        &input,
        serde_json::to_vec(&serde_json::json!([{
            "name": "watch",
            "password": "synthetic",
            "totp": "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=2"
        }]))
        .unwrap(),
    )
    .unwrap();
    assert!(
        run(root.path(), &["import", "--path", input.to_str().unwrap()])
            .status
            .success()
    );

    // Watch in human and JSON modes at once: both must refresh, then stop on one lock.
    let watchers: Vec<_> = [false, true]
        .into_iter()
        .map(|json| {
            let stdout_file = tempfile::NamedTempFile::new().unwrap();
            let stdout = stdout_file.reopen().unwrap();
            let stderr = tempfile::tempfile().unwrap();
            let mut command = isolated_pm(root.path());
            if json {
                command.arg("--json");
            }
            let watcher = command
                .args(["totp", "show", "watch", "--watch"])
                .stdout(Stdio::from(stdout_file.reopen().unwrap()))
                .stderr(Stdio::from(stderr.try_clone().unwrap()))
                .spawn_timeout("TOTP watch");
            (json, watcher, stdout_file, stdout, stderr)
        })
        .collect();
    let read = |mut file: &std::fs::File| {
        let mut output = String::new();
        file.rewind().unwrap();
        file.read_to_string(&mut output).unwrap();
        output
    };
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut watchers: Vec<_> = watchers
        .into_iter()
        .map(|(json, mut watcher, file, stdout, stderr)| {
            let output = loop {
                let output = read(&stdout);
                if output.lines().count() >= 4
                    || watcher.try_wait().unwrap().is_some()
                    || Instant::now() >= deadline
                {
                    break output;
                }
                thread::sleep(Duration::from_millis(25));
            };
            (json, watcher, file, stdout, stderr, output)
        })
        .collect();
    let locked = run(root.path(), &["lock"]);
    assert_success(&locked);
    let deadline = Instant::now() + Duration::from_secs(3);
    for (json, watcher, _file, stdout, stderr, output) in &mut watchers {
        let stopped = loop {
            if let Some(status) = watcher.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() >= deadline {
                watcher.kill().unwrap();
                watcher.wait().unwrap();
                break None;
            }
            thread::sleep(Duration::from_millis(25));
        };
        let json = *json;
        assert!(
            !stopped.expect("watch did not stop after locking").success(),
            "json={json}"
        );
        assert!(output.lines().count() >= 4, "watch output: {output}");
        let updates: Vec<String> = output
            .lines()
            .map(|line| {
                if json {
                    let value: serde_json::Value = serde_json::from_str(line).unwrap();
                    assert_eq!(value["ok"], true);
                    format!(
                        "TOTP: {} ({}s remaining)",
                        value["data"]["code"].as_str().unwrap(),
                        value["data"]["expires_in"].as_u64().unwrap()
                    )
                } else {
                    assert!(!line.contains('\x1b'));
                    line.to_string()
                }
            })
            .collect();
        assert!(updates.iter().all(|line| line.starts_with("TOTP: ")
            && (line.ends_with("(1s remaining)") || line.ends_with("(2s remaining)"))));
        assert!(
            updates
                .windows(2)
                .any(|pair| pair[0][6..12] != pair[1][6..12])
        );
        let error = if json {
            let output = read(stdout);
            let last: serde_json::Value =
                serde_json::from_str(output.lines().last().unwrap()).unwrap();
            assert_eq!(last["ok"], false);
            last["error"].as_str().unwrap().to_owned()
        } else {
            read(stderr)
        };
        assert!(error.contains("Unlock session changed"), "{error}");
    }
}

#[test]
fn executable_drives_a_key_vault_through_a_complete_lifecycle() {
    let root = tempfile::tempdir().unwrap();
    let key = root.path().join("vault.key");

    let mut server = ServerGuard::start(root.path());

    let created = isolated_pm(root.path())
        .args(["new", "--locked", "--key"])
        .arg(&key)
        .output_timeout("pm new --key");
    assert_success(&created);

    let unlocked = isolated_pm(root.path())
        .args(["unlock", "--key"])
        .arg(&key)
        .args(["--timeout", "0"])
        .output_timeout("pm unlock --key");
    assert_success(&unlocked);

    let added = run(
        root.path(),
        &[
            "add",
            "--name",
            "example",
            "--username",
            "alice",
            "--url",
            "https://example.com",
            "--generate-password",
            "--no-copy",
        ],
    );
    assert_success(&added);

    let viewed = run(root.path(), &["view"]);
    assert_success(&viewed);
    assert!(String::from_utf8_lossy(&viewed.stdout).contains("example"));

    let secret = run(root.path(), &["get", "example", "--password-only"]);
    assert_success(&secret);
    assert!(!secret.stdout.is_empty());

    let updated = run(
        root.path(),
        &[
            "update",
            "example",
            "--username",
            "bob",
            "--notes",
            "updated through the executable",
            "--password",
            "--generate-password",
        ],
    );
    assert_success(&updated);

    let history = run(root.path(), &["--json", "history", "example"]);
    assert_success(&history);
    let history: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    assert_eq!(history["ok"], true);
    assert_eq!(history["data"]["history"].as_array().unwrap().len(), 1);
    assert!(
        history["data"]["history"][0]
            .as_str()
            .unwrap()
            .parse::<jiff::Timestamp>()
            .is_ok()
    );

    let json_export = root.path().join("vault.json");
    // Generated passwords can start with characters that CSV deliberately rejects.
    let exported = isolated_pm(root.path())
        .args(["export", "--yes", "--path"])
        .arg(&json_export)
        .output_timeout("pm export");
    assert_success(&exported);
    assert!(json_export.is_file());

    // Portable imports let the executable exercise secret fields without a TTY prompt.
    let mut portable: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&json_export).unwrap()).unwrap();
    portable["items"][0]["custom_fields"] = serde_json::json!([
        {"name": "recovery-code", "value": "synthetic-custom-secret", "secret": true},
        {"name": "environment", "value": "production", "secret": false}
    ]);
    portable["items"][0]["totp"] = serde_json::json!(
        "otpauth://hotp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"
    );
    std::fs::write(&json_export, serde_json::to_vec(&portable).unwrap()).unwrap();

    let previewed = isolated_pm(root.path())
        .args(["import", "--path"])
        .arg(&json_export)
        .arg("--preview")
        .output_timeout("pm import --preview");
    assert_success(&previewed);

    assert!(run(root.path(), &["delete", "example"]).status.success());
    assert!(run(root.path(), &["trash"]).status.success());
    let trash = run(root.path(), &["--json", "trash"]);
    assert_success(&trash);
    let trash: serde_json::Value = serde_json::from_slice(&trash.stdout).unwrap();
    assert_eq!(trash["ok"], true);
    assert_eq!(trash["data"]["trash"].as_array().unwrap().len(), 1);
    assert_eq!(trash["data"]["trash"][0]["id"], 1);
    assert_eq!(trash["data"]["trash"][0]["name"], "example");
    assert_eq!(trash["data"]["trash"][0]["kind"], "login");
    assert!(trash["data"]["trash"][0].get("password").is_none());
    assert!(trash["data"]["trash"][0].get("notes").is_none());

    let imported = isolated_pm(root.path())
        .args(["import", "--path"])
        .arg(&json_export)
        .output_timeout("pm import");
    assert_success(&imported);
    assert!(String::from_utf8_lossy(&run(root.path(), &["view"]).stdout).contains("bob"));

    let hotp_watch = run(root.path(), &["totp", "show", "example", "--watch"]);
    assert!(!hotp_watch.status.success());
    assert!(String::from_utf8_lossy(&hotp_watch.stderr).contains("time-based authenticator"));
    let hotp = run(root.path(), &["totp", "show", "example"]);
    assert_success(&hotp);
    // In a pipe, only the code is printed; the counter note goes to stderr.
    assert_eq!(String::from_utf8_lossy(&hotp.stdout), "755224\n");
    assert!(String::from_utf8_lossy(&hotp.stderr).contains("counter 0"));

    assert!(
        run(root.path(), &["config", "--clipboard-timeout", "0"])
            .status
            .success()
    );
    for (flags, visible) in [
        (vec![], false),
        (vec!["--reveal-secrets"], true),
        (vec!["--field", "RECOVERY-CODE"], true),
    ] {
        let args: Vec<_> = ["--json", "get", "example"]
            .into_iter()
            .chain(flags)
            .collect();
        let result = run(root.path(), &args);
        assert_success(&result);
        let output: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(
            output["data"]
                .to_string()
                .contains("synthetic-custom-secret"),
            visible
        );
        assert!(
            !output["data"]
                .to_string()
                .contains(&String::from_utf8_lossy(&secret.stdout).to_string())
        );
    }
    let public = run(root.path(), &["get", "example", "--field", "environment"]);
    assert_success(&public);
    assert_eq!(String::from_utf8_lossy(&public.stdout).trim(), "production");
    for args in [
        vec!["--json", "get", "example", "--field", "missing"],
        vec![
            "--json",
            "get",
            "example",
            "--field",
            "recovery-code",
            "--copy",
        ],
    ] {
        let result = run(root.path(), &args);
        assert!(!result.status.success());
        let output: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(output["ok"], false);
        assert!(!String::from_utf8_lossy(&result.stdout).contains("synthetic-custom-secret"));
    }

    let backup = root.path().join("vault.pmbackup");
    let backed_up = isolated_pm(root.path())
        .args(["backup", "create", "--path"])
        .arg(&backup)
        .arg("--key")
        .arg(&key)
        .output_timeout("pm backup create");
    assert_success(&backed_up);
    assert!(backup.is_file());

    assert!(run(root.path(), &["lock"]).status.success());
    let restored = isolated_pm(root.path())
        .args(["--json", "backup", "restore", "--path"])
        .arg(&backup)
        .arg("--key")
        .arg(&key)
        .output_timeout("pm backup restore");
    assert_success(&restored);
    let receipt: serde_json::Value = serde_json::from_slice(&restored.stdout).unwrap();
    let restored_id = receipt["data"]["vaultFile"].as_str().unwrap();
    let unlocked = isolated_pm(root.path())
        .args(["unlock", "--vault-file", restored_id, "--key"])
        .arg(&key)
        .args(["--timeout", "0"])
        .output_timeout("pm unlock restored backup");
    assert_success(&unlocked);
    assert!(String::from_utf8_lossy(&run(root.path(), &["view"]).stdout).contains("example"));

    let hotp = run(root.path(), &["totp", "show", "example"]);
    assert_success(&hotp);
    assert_eq!(String::from_utf8_lossy(&hotp.stdout), "287082\n");
    assert!(String::from_utf8_lossy(&hotp.stderr).contains("counter 1"));

    assert!(run(root.path(), &["kill"]).status.success());
    server.active = false;
}

#[test]
fn deleting_a_selected_or_default_vault_preserves_other_vaults_and_shared_keys() {
    let root = tempfile::tempdir().unwrap();
    let _guard = ServerGuard::start(root.path());
    let keys: Vec<_> = (0..3)
        .map(|i| root.path().join(format!("vault-{i}.key")))
        .collect();
    let mut ids = Vec::new();
    for key in &keys {
        assert!(
            run(
                root.path(),
                &["new", "--locked", "--key", key.to_str().unwrap()]
            )
            .status
            .success()
        );
        let listed = run(root.path(), &["--json", "vaults"]);
        let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
        let added = listed["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|vault| vault["file"].as_str())
            .find(|id| !ids.iter().any(|saved: &String| saved == id))
            .unwrap()
            .to_owned();
        ids.push(added);
    }
    assert!(
        run(root.path(), &["config", "--default-vault", &ids[0]])
            .status
            .success()
    );
    // Explicit selection overrides the default, and authentication cannot select
    // a different vault or remove its key file on failure.
    let wrong_key = run(
        root.path(),
        &[
            "vaults",
            "delete",
            &ids[1],
            "--yes",
            "--key",
            keys[0].to_str().unwrap(),
        ],
    );
    assert!(!wrong_key.status.success());
    assert!(keys.iter().all(|key| key.is_file()));
    assert!(
        ids.iter()
            .all(|id| root.path().join("data").join(id).is_file())
    );
    let deleted = run(
        root.path(),
        &[
            "vaults",
            "delete",
            &ids[1],
            "--yes",
            "--key",
            keys[1].to_str().unwrap(),
            "--keep-key",
        ],
    );
    assert_success(&deleted);
    assert!(keys[1].is_file());
    assert!(!root.path().join("data").join(&ids[1]).exists());
    assert!(root.path().join("data").join(&ids[0]).is_file());
    // The configured default still selects the right file with two vaults left.
    let deleted = run(
        root.path(),
        &[
            "vaults",
            "delete",
            "--yes",
            "--key",
            keys[0].to_str().unwrap(),
        ],
    );
    assert_success(&deleted);
    assert!(!keys[0].exists());
    assert!(!root.path().join("data").join(&ids[0]).exists());
    assert!(root.path().join("data").join(&ids[2]).is_file());
    assert!(keys[2].is_file());
}

/// The Android app's encrypted vault snapshot opens in the CLI as its own vault.
#[test]
fn a_vault_file_saved_by_the_android_app_is_added_and_opened() {
    use password_manager::{
        mobile::{Binary, MobileVault},
        types::{ItemKind, PasswordEntry, ServerCommand, TypedEntry},
    };
    let phone = tempfile::tempdir().unwrap();
    let api = MobileVault::new(phone.path().to_path_buf()).unwrap();
    let call = |request: &str, key: Option<&[u8]>| {
        let key = key.map(|key| key.to_vec().into());
        let bytes = Binary { data: None, key };
        api.call_binary(request, bytes).unwrap()
    };
    let (_, key) = call(r#"{"op":"new_key_file"}"#, None);
    let key = key.unwrap();
    call(r#"{"op":"create_key"}"#, Some(&key));
    let add = ServerCommand::Add {
        entry: TypedEntry {
            entry: PasswordEntry {
                name: "From the phone".into(),
                username: None,
                password: "synthetic-secret".into(),
                url: None,
                notes: None,
                copy: false,
            },
            kind: ItemKind::Login,
            additional_urls: vec![],
            custom_fields: vec![],
            tags: vec![],
            favorite: false,
        },
        copy_timeout: 0,
        check_strength: false,
    };
    call(
        &serde_json::json!({"op": "vault", "command": add}).to_string(),
        None,
    );
    let (_, snapshot) = call(r#"{"op":"snapshot"}"#, None);

    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    std::fs::write(root.join("phone.key"), &*key).unwrap();
    std::fs::write(root.join("phone.enc"), &*snapshot.unwrap()).unwrap();
    let _server = ServerGuard::start(root);
    create_unlocked_key_vault(root, None);
    assert_success(&run(
        root,
        &["vaults", "import", "--path", "phone.enc", "--name", "Phone"],
    ));
    // The open vault stays open, and the added one keeps its own key file.
    assert_success(&run(root, &["list"]));
    assert_success(&run(root, &["lock"]));
    assert_success(&run(
        root,
        &["unlock", "--vault", "Phone", "--key", "phone.key"],
    ));
    let listed = run(root, &["list"]);
    assert_success(&listed);
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.contains("From the phone"), "{listed}");
}

#[test]
fn explicit_vault_selection_and_rekey_preserve_the_vault_id() {
    let root = tempfile::tempdir().unwrap();
    let first_key = root.path().join("first.key").display().to_string();
    let second_key = root.path().join("second.key").display().to_string();
    let replacement_key = root.path().join("replacement.key").display().to_string();
    let initial = isolated_pm(root.path())
        .args(["--json", "vaults"])
        .output_timeout("pm vaults before server startup");
    assert_success(&initial);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&initial.stdout).unwrap()["data"],
        serde_json::json!([])
    );

    let _guard = ServerGuard::start(root.path());
    assert!(
        run(root.path(), &["new", "--locked", "--key", &first_key])
            .status
            .success()
    );
    let listed = run(root.path(), &["--json", "vaults"]);
    let first_id = serde_json::from_slice::<serde_json::Value>(&listed.stdout).unwrap()["data"][0]
        ["file"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(first_id.ends_with(".enc"));
    assert!(
        run(root.path(), &["new", "--locked", "--key", &second_key])
            .status
            .success()
    );

    let missing = run(
        root.path(),
        &["unlock", "--vault-file", "missing.enc", "--key", &first_key],
    );
    assert_eq!(missing.status.code(), Some(3));
    let traversal = run(
        root.path(),
        &[
            "unlock",
            "--vault-file",
            "../other.enc",
            "--key",
            &first_key,
        ],
    );
    assert_eq!(traversal.status.code(), Some(2));
    let missing_key = root.path().join("absent.key").display().to_string();
    let unreadable = run(
        root.path(),
        &["unlock", "--vault-file", &first_id, "--key", &missing_key],
    );
    assert_eq!(unreadable.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unreadable.stderr).contains("could not read key file"));
    let wrong_key = run(
        root.path(),
        &["unlock", "--vault-file", &first_id, "--key", &second_key],
    );
    assert_eq!(wrong_key.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&wrong_key.stderr).contains("incorrect password/key or modified")
    );

    assert!(
        run(
            root.path(),
            &["unlock", "--vault-file", &first_id, "--key", &first_key]
        )
        .status
        .success()
    );
    assert!(
        run(root.path(), &["rekey", "--key", &replacement_key])
            .status
            .success()
    );
    assert!(run(root.path(), &["lock"]).status.success());
    assert_eq!(
        run(
            root.path(),
            &["unlock", "--vault-file", &first_id, "--key", &first_key]
        )
        .status
        .code(),
        Some(2)
    );
    assert!(
        run(
            root.path(),
            &[
                "unlock",
                "--vault-file",
                &first_id,
                "--key",
                &replacement_key
            ]
        )
        .status
        .success()
    );
    assert!(run(root.path(), &["lock"]).status.success());
    // Corrupting one vault does not block selecting an unrelated healthy vault.
    std::fs::write(root.path().join("data").join(&first_id), b"invalid header").unwrap();
    let damaged = run(
        root.path(),
        &[
            "unlock",
            "--vault-file",
            &first_id,
            "--key",
            &replacement_key,
        ],
    );
    assert_eq!(damaged.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&damaged.stderr).contains("truncated encrypted vault header"));
    let vaults = run(root.path(), &["--json", "vaults"]);
    let vaults: serde_json::Value = serde_json::from_slice(&vaults.stdout).unwrap();
    let second_id = vaults["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|vault| vault["file"].as_str())
        .find(|id| *id != first_id)
        .unwrap();
    // A key file opens exactly one vault, so it is found without a selection.
    let found = run(root.path(), &["unlock", "--key", &second_key]);
    assert_success(&found);
    assert!(run(root.path(), &["lock"]).status.success());
    assert!(
        run(root.path(), &["config", "--default-vault", second_id])
            .status
            .success()
    );
    assert!(
        run(root.path(), &["unlock", "--key", &second_key])
            .status
            .success()
    );
}

#[test]
#[cfg(target_os = "linux")]
fn command_launch_waits_for_a_busy_executable() {
    let root = tempfile::tempdir().unwrap();
    let executable = root.path().join("pm");
    std::fs::copy(env!("CARGO_BIN_EXE_pm"), &executable).unwrap();
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(&executable)
        .unwrap();
    let mut command = Command::new(&executable);
    command.arg("--version");
    assert_eq!(
        command.spawn().unwrap_err().kind(),
        std::io::ErrorKind::ExecutableFileBusy
    );
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        drop(writer);
    });
    let output = command.output_timeout("executable with a transient writable handle");
    release.join().unwrap();
    assert_success(&output);
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("pm "));
}

#[test]
fn capture_inheritance_fixture() {
    let Ok(mode) = std::env::var("PM_TEST_CAPTURE_MODE") else {
        return;
    };
    let root = PathBuf::from(std::env::var_os("PM_TEST_CAPTURE_ROOT").unwrap());
    if mode == "descendant" {
        std::fs::write(root.join("ready"), b"ready").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !root.join("release").exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(25));
        }
        if !root.join("release").exists() {
            println!("descendant waited for pipe EOF timeout");
        }
        std::fs::write(root.join("finished"), b"finished").unwrap();
        return;
    }
    assert_eq!(mode, "launcher");
    // Deliberately inherit the capture handles, just as a detached Windows
    // process can. The launcher exits while its descendant holds them open.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "capture_inheritance_fixture", "--nocapture"])
        .env("PM_TEST_CAPTURE_MODE", "descendant")
        .spawn()
        .unwrap();
    thread::spawn(move || {
        let _ = child.wait();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !root.join("ready").exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(root.join("ready").exists(), "descendant did not start");
    println!("launcher exited while descendant remained alive");
}

#[test]
fn output_capture_returns_when_launcher_exits_while_descendant_holds_handles() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "capture_inheritance_fixture", "--nocapture"])
        .env("PM_TEST_CAPTURE_MODE", "launcher")
        .env("PM_TEST_CAPTURE_ROOT", root.path())
        .output_timeout("launcher with inherited output handles");
    // Release the descendant before assertions so even a failed check cleans up.
    std::fs::write(root.path().join("release"), b"release").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !root.path().join("finished").exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        root.path().join("finished").exists(),
        "descendant did not finish"
    );
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("launcher exited while descendant remained alive"));
    assert!(
        !stdout.contains("descendant waited for pipe EOF timeout"),
        "output capture waited for the descendant instead of the launcher"
    );
}

#[test]
fn permanent_deletion_requires_explicit_noninteractive_confirmation() {
    let root = tempfile::tempdir().unwrap();
    let _guard = ServerGuard::start(root.path());
    let key = create_unlocked_key_vault(root.path(), None);
    assert!(
        run(
            root.path(),
            &[
                "add",
                "--name",
                "Disposable",
                "--generate-password",
                "--no-copy"
            ]
        )
        .status
        .success()
    );
    assert!(run(root.path(), &["delete", "--id", "1"]).status.success());
    for args in [
        vec!["purge", "--all"],
        vec!["vaults", "delete", "--key", key.to_str().unwrap()],
    ] {
        let refused = run(root.path(), &args);
        assert_eq!(refused.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&refused.stderr).contains("--yes"));
        assert!(key.exists());
    }
    assert!(
        run(root.path(), &["purge", "--all", "--yes"])
            .status
            .success()
    );
    assert!(
        run(
            root.path(),
            &["vaults", "delete", "--key", key.to_str().unwrap(), "--yes"]
        )
        .status
        .success()
    );
    assert!(!key.exists());
}

#[cfg(unix)]
#[test]
fn lost_mutation_replies_report_the_operation_id_without_suggesting_blind_retry() {
    use password_manager::protocol::{
        FRAME_HEADER_LEN, PREFACE, ResponsePayload, RpcResponse, ServerStatus, decode_request,
        frame_length, hello, response_frame,
    };
    use std::io::Write;
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("data")).unwrap();
    std::fs::create_dir_all(root.path().join("config")).unwrap();
    // A stand-in server at this profile's endpoint.
    let endpoint = password_manager::endpoint::service_endpoint_for(&root.path().join("data"));
    password_manager::endpoint::prepare_private_dir(endpoint.parent().unwrap()).unwrap();
    let _ = std::fs::remove_file(&endpoint);
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).unwrap();
    let server = thread::spawn(move || {
        let mut operation = None;
        // Lookups before the mutation get a status reply; the mutation's is lost.
        while operation.is_none() {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut preface = [0; PREFACE.len()];
            stream.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, PREFACE);
            stream.write_all(&hello()).unwrap();
            let mut header = [0; FRAME_HEADER_LEN];
            stream.read_exact(&mut header).unwrap();
            let mut payload = vec![0; frame_length(header)];
            stream.read_exact(&mut payload).unwrap();
            let envelope = decode_request(&payload).unwrap();
            if let Some(id) = envelope.operation_id {
                operation = Some(id);
            } else {
                let response =
                    RpcResponse::success(ResponsePayload::Status(ServerStatus::new(false, None)));
                stream
                    .write_all(&response_frame(&response).unwrap())
                    .unwrap();
            }
        }
        operation.unwrap()
    });
    let output = run(
        root.path(),
        &[
            "--json",
            "add",
            "--name",
            "Synthetic",
            "--generate-password",
            "--no-copy",
        ],
    );
    let id = server.join().unwrap();
    let _ = std::fs::remove_file(&endpoint);
    assert_eq!(output.status.code(), Some(1));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["uncertain"], true);
    assert_eq!(result["operationId"], id);
    assert!(
        result["error"]
            .as_str()
            .unwrap()
            .contains("Do not retry blindly")
    );
}

#[test]
fn operation_inspection_and_empty_audits_have_clear_outcomes() {
    let root = tempfile::tempdir().unwrap();
    let _guard = ServerGuard::start(root.path());
    let _key = create_unlocked_key_vault(root.path(), None);
    let report = run(root.path(), &["audit"]);
    assert_success(&report);
    let text = String::from_utf8(report.stdout).unwrap();
    assert!(text.contains("No passwords to assess"));
    assert!(!text.contains("100/100"));
    let outcome = run(root.path(), &["operation", "--id", &"a".repeat(32)]);
    assert_success(&outcome);
    assert!(String::from_utf8_lossy(&outcome.stdout).contains("Inspect the vault"));
}
