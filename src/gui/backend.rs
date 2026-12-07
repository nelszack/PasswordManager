use password_manager::{
    client::AuthenticatedClient,
    config::{self, Config, ConfigChanges},
    file::{
        AtomicWriteMode, atomic_write_private, config_dir, data_dir, set_private_dir_perms,
        set_private_perms, sync_parent,
    },
    protocol::{OperationState, ProtocolResponse, RequestEnvelope, ResponsePayload},
    secret::SecretString,
    server,
};

#[derive(Clone, Debug)]
pub enum Reply {
    Vaults {
        vaults: Vec<String>,
        names: super::vault_names::Names,
    },
    Created {
        reply: Box<Reply>,
        names: super::vault_names::Names,
    },
    Names(super::vault_names::Names),
    /// An unlock, with the status and first list fetched right after it.
    Bootstrap {
        unlock: Box<Reply>,
        status: Box<Reply>,
        list: Option<Box<Reply>>,
    },
    /// The list reloaded after saving a new item, with that item's description.
    Saved {
        reply: Box<Reply>,
        saved: super::presentation::SavedItem,
    },
    WebsiteOpened,
    Configuration(Config),
    Server {
        response: Box<ProtocolResponse>,
        vaults: Vec<String>,
        pending: Vec<String>,
    },
    Settings {
        conf: Config,
        restart_required: bool,
    },
    Copied,
    Acknowledged,
    KeyFile(Option<SecretString>),
    PickedFile(super::workflows::Field, Option<SecretString>),
    AttachmentPath(Option<String>),
    Local(String),
}

#[derive(Clone, Debug)]
pub struct Failure {
    pub message: String,
    pub uncertain_operation: Option<String>,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            uncertain_operation: None,
        }
    }
}

pub fn connect(client: &AuthenticatedClient) -> Result<Reply, Failure> {
    server::start(client.port).map_err(String::from)?;
    attach(client)
}

/// Probe an existing server without starting one or changing its configuration.
pub fn attach(client: &AuthenticatedClient) -> Result<Reply, Failure> {
    request(
        client,
        RequestEnvelope::new(password_manager::types::ServerCommand::Status),
    )
}

/// Discovery is local and works independently of the server's status.
pub fn discover_vaults() -> Result<Reply, Failure> {
    Ok(Reply::Vaults {
        vaults: cached_vaults_at(&data_dir(), true)?,
        names: super::vault_names::Names::read(&super::vault_names::path())
            .map_err(Failure::from)?,
    })
}

type ListingCache = std::sync::Mutex<super::discovery::DirectoryCache<Vec<String>>>;
static VAULTS: std::sync::LazyLock<ListingCache> = std::sync::LazyLock::new(ListingCache::default);
static PENDING: std::sync::LazyLock<ListingCache> = std::sync::LazyLock::new(ListingCache::default);
fn cached_vaults_at(directory: &std::path::Path, force: bool) -> Result<Vec<String>, Failure> {
    VAULTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .read(directory, 0, force, || discover_vaults_at(directory))
}

fn discover_vaults_at(directory: &std::path::Path) -> Result<Vec<String>, Failure> {
    match password_manager::file::list_vault_files(directory) {
        Ok(names) => Ok(names),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(error) => Err(Failure::from(format!("Could not list vaults: {error}"))),
    }
}

pub fn reload_settings() -> Result<Reply, Failure> {
    reload_settings_at(&config_dir().join("config.toml"))
}

fn reload_settings_at(path: &std::path::Path) -> Result<Reply, Failure> {
    // try_read_config creates missing files and backfills defaults. A desktop
    // refresh must be read-only, including for absent and partial config files.
    let conf: Config = match std::fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).map_err(|error| {
            Failure::from(format!(
                "Could not reload settings at {}: {error}",
                path.display()
            ))
        })?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(error) => return Err(Failure::from(format!("Could not reload settings: {error}"))),
    };
    super::settings::SettingsDraft::from(&conf)
        .changes()
        .map_err(Failure::from)?;
    if let Some(vault) = &conf.unlock.vault_id {
        password_manager::vault::validate_vault_filename(vault)
            .map_err(|error| Failure::from(error.to_string()))?;
    }
    Ok(Reply::Configuration(conf))
}

pub fn save_vault_name(id: &str, label: &str) -> Result<Reply, Failure> {
    super::vault_names::Names::save(&super::vault_names::path(), id, label)
        .map(Reply::Names)
        .map_err(Failure::from)
}

pub fn open_created(
    client: &AuthenticatedClient,
    id: String,
    name: String,
    key: password_manager::types::PasswordType,
    timeout: u64,
) -> Result<Reply, Failure> {
    let names = super::vault_names::Names::save(&super::vault_names::path(), &id, &name).map_err(
        |message| {
            Failure::from(format!(
                "Your vault was created but is still locked. {message}"
            ))
        },
    )?;
    let reply = request(
        client,
        RequestEnvelope::new(password_manager::types::ServerCommand::Unlock(
            password_manager::types::UnlockInfo {
                key,
                timeout,
                vault_file: Some(id),
            },
        )),
    )
    .map_err(|mut failure| {
        failure.message = format!(
            "Your vault was created. Unlock it to continue. {}",
            failure.message
        );
        failure
    })?;
    Ok(Reply::Created {
        reply: Box::new(reply),
        names,
    })
}

/// Unlock, then fetch the status and the list the app would request next,
/// both at once over the persistent channel, so the vault appears after one
/// round of the event loop. Without a successful unlock (or status), only the
/// unlock's own reply is returned and the app asks as before.
pub fn unlock(
    client: &AuthenticatedClient,
    envelope: RequestEnvelope,
    mut list: RequestEnvelope,
    bind_list: bool,
) -> Result<Reply, Failure> {
    let unlocked = request(client, envelope)?;
    let session = match &unlocked {
        Reply::Server { response, .. }
            if response.code == password_manager::protocol::ResponseCode::Success as i32 =>
        {
            response.session_id.clone()
        }
        _ => None,
    };
    let Some(session) = session else {
        return Ok(unlocked);
    };
    // Bound to the session this unlock opened, like the app's own list request.
    if bind_list {
        list.expected_session = Some(session);
    }
    let (status, list) = std::thread::scope(|scope| {
        let listing = scope.spawn(|| request(client, list));
        let status = request(
            client,
            RequestEnvelope::new(password_manager::types::ServerCommand::Status),
        );
        (status, listing.join().ok().and_then(Result::ok))
    });
    Ok(match status {
        Ok(status) => Reply::Bootstrap {
            unlock: Box::new(unlocked),
            status: Box::new(status),
            list: list.map(Box::new),
        },
        Err(_) => unlocked,
    })
}

pub fn request(client: &AuthenticatedClient, envelope: RequestEnvelope) -> Result<Reply, Failure> {
    // Invalidate even after a lost reply: creation/deletion may have committed.
    struct InvalidateVaults(bool);
    impl Drop for InvalidateVaults {
        fn drop(&mut self) {
            if self.0 {
                VAULTS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .invalidate();
            }
        }
    }
    let _invalidate = InvalidateVaults(envelope.command.is_mutation());
    let operation_id = envelope.operation_id.clone();
    let journal = Journal::new(client.port);
    if let Some(id) = &operation_id {
        journal.begin(id)?;
    }
    let response = match client.request_envelope_tracked(envelope) {
        Ok(response) => response,
        Err(error) => {
            if !error.sent
                && let Some(id) = &operation_id
            {
                journal.finish(id)?;
            }
            return Err(Failure {
                uncertain_operation: error
                    .uncertain_operation(operation_id.as_deref())
                    .map(str::to_owned),
                message: error.message,
            });
        }
    };
    if let Some(id) = &operation_id
        && response
            .operation
            .as_ref()
            .is_none_or(|receipt| journal_may_forget(receipt.state))
    {
        journal.finish(id).map_err(|error| Failure {
            message: error.message,
            uncertain_operation: Some(id.clone()),
        })?;
    }
    if let ResponsePayload::Operation(receipt) = &response.payload
        && journal_may_forget(receipt.state)
    {
        journal.finish(&receipt.operation_id)?;
    }
    let vaults = if matches!(&response.payload, ResponsePayload::Status(_)) {
        // Vault discovery is local and never decrypts a vault.
        cached_vaults_at(&data_dir(), false)?
    } else {
        vec![]
    };
    Ok(Reply::Server {
        response: Box::new(response),
        vaults,
        pending: journal.pending()?,
    })
}

/// Desktop policy: an operation leaves the journal only once its outcome is
/// settled and needs no review. A state that needs review, including a
/// settled `CommittedDurabilityUnknown`, stays until the user acknowledges it
/// (the extension instead forgets that one after a warning; see
/// [`OperationState`]).
pub(super) fn journal_may_forget(state: OperationState) -> bool {
    state.is_settled() && !state.needs_review()
}

pub fn acknowledge(client: &AuthenticatedClient, id: &str) -> Result<Reply, Failure> {
    Journal::new(client.port).finish(id)?;
    Ok(Reply::Acknowledged)
}

// Only operation IDs go to disk. A lost reply must remain reviewable after the
// window closes, and restarting the GUI must never implicitly retry a change.
struct Journal {
    directory: std::path::PathBuf,
    port: u16,
}

impl Journal {
    fn new(port: u16) -> Self {
        Self {
            directory: data_dir().join("desktop-operations"),
            port,
        }
    }
    fn path(&self, id: &str) -> Result<std::path::PathBuf, Failure> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::from(
                "Invalid desktop operation identifier.".to_owned(),
            ));
        }
        Ok(self.directory.join(format!("{}-{id}.pending", self.port)))
    }
    fn begin(&self, id: &str) -> Result<(), Failure> {
        let path = self.path(id)?;
        let result = (|| -> std::io::Result<()> {
            std::fs::create_dir_all(&self.directory)?;
            set_private_dir_perms(&self.directory)?;
            let file = tempfile::NamedTempFile::new_in(&self.directory)?;
            set_private_perms(file.path())?;
            file.as_file().sync_all()?;
            file.persist(&path).map_err(|error| error.error)?;
            sync_parent(&path)
        })();
        PENDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate();
        result.map_err(|error| {
            Failure::from(format!(
                "Could not record the operation before sending it: {error}"
            ))
        })
    }
    fn finish(&self, id: &str) -> Result<(), Failure> {
        let path = self.path(id)?;
        let result = match std::fs::remove_file(&path) {
            Ok(()) => sync_parent(&path).map_err(|error| Failure::from(error.to_string())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(Failure::from(format!(
                "Could not clear the desktop operation record: {error}"
            ))),
        };
        PENDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate();
        result
    }
    fn pending(&self) -> Result<Vec<String>, Failure> {
        PENDING.lock().unwrap_or_else(|e| e.into_inner()).read(
            &self.directory,
            self.port,
            false,
            || self.scan_pending(),
        )
    }
    fn scan_pending(&self) -> Result<Vec<String>, Failure> {
        let entries = match std::fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(error) => return Err(Failure::from(error.to_string())),
        };
        let prefix = format!("{}-", self.port);
        let mut ids = vec![];
        for entry in entries {
            let name = entry
                .map_err(|error| Failure::from(error.to_string()))?
                .file_name();
            if let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix(&prefix))
                .and_then(|name| name.strip_suffix(".pending"))
                && self.path(id).is_ok()
            {
                ids.push(id.to_owned());
            }
        }
        ids.sort();
        Ok(ids)
    }
}

/// Connects this device to a sync server exactly as `pm sync connect` does:
/// the address and credential are verified together before either is saved.
pub fn connect_cloud(url: &str, token: &SecretString) -> Result<Reply, Failure> {
    let path = config_dir().join("config.toml");
    password_manager::cloud::validate_server_url(url).map_err(Failure::from)?;
    let current = config::try_read_config(&path)?;
    let conf = tokio::runtime::Handle::current()
        .block_on(password_manager::cloud::connect_with_token(
            current,
            url,
            token.expose(),
            &path,
        ))
        .map_err(|error| Failure::from(format!("Connection failed: {error}")))?;
    Ok(Reply::Configuration(conf))
}

pub fn save_settings(changes: ConfigChanges) -> Result<Reply, Failure> {
    let path = config_dir().join("config.toml");
    save_settings_at(changes, &path, server::is_running)
}

fn save_settings_at(
    changes: ConfigChanges,
    path: &std::path::Path,
    is_running: impl FnOnce(u16) -> bool,
) -> Result<Reply, Failure> {
    let current = config::try_read_config(path)?;
    let running = is_running(current.server.port);
    let requested_port = if changes.reset {
        server::DEFAULT_PORT
    } else {
        changes.server_port.unwrap_or(current.server.port)
    };
    if running && requested_port != current.server.port {
        return Err(Failure::from(
            "Stop the running server before changing its configured port.".to_owned(),
        ));
    }
    let previous = current.clone();
    let conf = config::try_update(current, changes, path)?;
    let restart_required = running && previous.restart_required_by(&conf);
    Ok(Reply::Settings {
        conf,
        restart_required,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_discovery_lists_sorted_vault_files_without_opening_them() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("z.enc"), b"not a decryptable vault").unwrap();
        std::fs::write(root.path().join("a.enc"), b"").unwrap();
        std::fs::write(root.path().join("other.toml"), b"").unwrap();
        std::fs::create_dir(root.path().join("directory.enc")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.path().join("a.enc"), root.path().join("link.enc"))
            .unwrap();
        assert_eq!(
            discover_vaults_at(root.path()).unwrap(),
            vec!["a.enc", "z.enc"]
        );
        assert!(
            discover_vaults_at(&root.path().join("missing"))
                .unwrap()
                .is_empty()
        );
        assert!(!root.path().join("missing").exists());
        assert!(discover_vaults_at(&root.path().join("a.enc")).is_err());
    }

    #[test]
    fn configuration_reload_is_read_only_for_missing_and_partial_files() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("missing-directory").join("config.toml");
        let Reply::Configuration(conf) = reload_settings_at(&path).unwrap() else {
            panic!()
        };
        assert_eq!(conf, Config::default());
        assert!(!path.parent().unwrap().exists());
        let path = root.path().join("config.toml");
        let partial = "# preserve this comment\n[genpass]\nlength = 42\n";
        std::fs::write(&path, partial).unwrap();
        let Reply::Configuration(conf) = reload_settings_at(&path).unwrap() else {
            panic!()
        };
        assert_eq!(conf.genpass.length, 42);
        assert_eq!(conf.server, Config::default().server);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), partial);
    }

    #[test]
    fn configuration_reload_rejects_invalid_settings_without_rewriting_disk() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        for invalid in [
            "not toml",
            "[genpass]\nlength = 256\n",
            "[server]\nport = 0\n",
            "[unlock]\nvault_id = '../outside.enc'\n",
            "[unlock]\nvault_id = ''\n",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(reload_settings_at(&path).is_err(), "{invalid}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), invalid);
        }
        // Lengths older releases accepted reload within the shared range.
        std::fs::write(&path, "[genpass]\nlength = 5\n").unwrap();
        let Ok(Reply::Configuration(conf)) = reload_settings_at(&path) else {
            panic!("a legacy generator length should reload");
        };
        assert_eq!(conf.genpass.length, 8);
    }

    #[test]
    fn saving_settings_preserves_unedited_cli_changes_and_reports_restarts() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let mut draft = super::super::settings::SettingsDraft::from(&Config::default());
        draft.edit(super::super::settings::Field::HistoryLimit, "25".into());
        config::try_update(
            Config::default(),
            ConfigChanges {
                genpass_length: Some(42),
                genpass_stats: Some(true),
                ..Default::default()
            },
            &path,
        )
        .unwrap();
        let Reply::Settings {
            conf,
            restart_required,
        } = save_settings_at(draft.changes().unwrap(), &path, |_| true).unwrap()
        else {
            panic!()
        };
        assert_eq!(conf.genpass.length, 42);
        assert!(conf.genpass.stats);
        assert_eq!(conf.recovery.password_history_limit, 25);
        assert!(restart_required);
        assert_eq!(config::try_read_config(&path).unwrap(), conf);
    }

    #[test]
    fn port_changes_and_resets_require_stopping_the_configured_server() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        let initial = config::try_update(
            Config::default(),
            ConfigChanges {
                server_port: Some(8787),
                ..Default::default()
            },
            &path,
        )
        .unwrap();
        for changes in [
            ConfigChanges {
                server_port: Some(8888),
                ..Default::default()
            },
            ConfigChanges {
                reset: true,
                ..Default::default()
            },
        ] {
            assert!(
                save_settings_at(changes, &path, |port| {
                    assert_eq!(port, 8787);
                    true
                })
                .is_err()
            );
            assert_eq!(config::try_read_config(&path).unwrap(), initial);
        }
        let Reply::Settings {
            conf,
            restart_required,
        } = save_settings_at(
            ConfigChanges {
                reset: true,
                ..Default::default()
            },
            &path,
            |_| false,
        )
        .unwrap()
        else {
            panic!()
        };
        assert_eq!(conf, Config::default());
        assert!(!restart_required);
    }

    #[test]
    fn journal_survives_reopening_and_is_scoped_to_the_server_port() {
        let root = tempfile::tempdir().unwrap();
        let journal = Journal {
            directory: root.path().join("operations"),
            port: 7878,
        };
        let id = "a".repeat(32);
        journal.begin(&id).unwrap();
        let reopened = Journal {
            directory: journal.directory.clone(),
            port: 7878,
        };
        assert_eq!(reopened.pending().unwrap(), vec![id.clone()]);
        assert!(
            Journal {
                directory: journal.directory.clone(),
                port: 8787
            }
            .pending()
            .unwrap()
            .is_empty()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(journal.path(&id).unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(journal.begin("../../outside").is_err());
        journal.finish(&id).unwrap();
        assert!(reopened.pending().unwrap().is_empty());
    }
}

/// Generate from the same Clap metadata as the CLI; never truncate an existing file.
pub fn save_completions(
    shell: clap_complete::Shell,
    path: &std::path::Path,
) -> Result<Reply, Failure> {
    use clap::CommandFactory;
    let mut bytes = Vec::new();
    clap_complete::generate(
        shell,
        &mut password_manager::cli::Cli::command(),
        "pm",
        &mut bytes,
    );
    atomic_write_private(path, &bytes, AtomicWriteMode::CreateNew)
        .map_err(|error| Failure::from(error.to_string()))?;
    Ok(Reply::Local(format!(
        "Completions saved to {}",
        path.display()
    )))
}

#[cfg(test)]
mod completion_tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn desktop_completion_files_match_cli_and_preserve_existing_destinations() {
        let directory = tempfile::tempdir().unwrap();
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Elvish,
            clap_complete::Shell::Fish,
            clap_complete::Shell::PowerShell,
            clap_complete::Shell::Zsh,
        ] {
            let path = directory.path().join(shell.to_string());
            let mut expected = Vec::new();
            clap_complete::generate(
                shell,
                &mut password_manager::cli::Cli::command(),
                "pm",
                &mut expected,
            );
            save_completions(shell, &path).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), expected);
            std::fs::write(&path, "keep this file").unwrap();
            assert!(save_completions(shell, &path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"keep this file");
        }
    }
}

/// Where to subscribe for pushed server status; equal sources share one
/// subscription across view updates. A new `endpoint` number (another port,
/// or a stopped service) starts a new subscription.
#[derive(Hash)]
pub(super) struct EventSource {
    pub(super) endpoint: u64,
    pub(super) port: u16,
    pub(super) token_path: std::path::PathBuf,
}

/// What the status subscription delivers to the window.
#[derive(Clone, Debug)]
pub enum StatusEvent {
    /// An authenticated status record, completed like a status reply.
    Record(Box<Reply>),
    /// A record arrived but its local details could not be read: request status.
    Refresh,
    /// The subscription ended or was refused; poll until it reconnects.
    Ended,
}

/// Each authenticated status record from the server becomes a status reply,
/// with the local vault list and operation journal a status request adds.
/// Records carry no secrets and never count as vault activity.
pub(super) fn status_events(
    source: &EventSource,
) -> impl iced::futures::Stream<Item = super::Message> + use<> {
    let mut client = AuthenticatedClient::new(source.port);
    client.token_path = source.token_path.clone();
    let endpoint = source.endpoint;
    iced::stream::channel(16, async move |output| {
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let current = std::sync::Arc::new(std::sync::Mutex::new(None));
        let connection = current.clone();
        std::thread::spawn(move || {
            forward_status_events(&client, endpoint, output, &stopped, &connection)
        });
        // Iced drops this future when the subscription ends (reconnect, token
        // path change, server stop). The guard then drops `stop`, which wakes
        // the thread from its reconnect backoff, and closes the open connection,
        // which wakes a blocked read, so the thread exits at once.
        let _guard = SubscriptionGuard {
            _stop: stop,
            current,
        };
        std::future::pending::<()>().await
    })
}

type CurrentConnection =
    std::sync::Arc<std::sync::Mutex<Option<password_manager::client::StatusEventsShutdown>>>;

struct SubscriptionGuard {
    _stop: std::sync::mpsc::Sender<()>,
    current: CurrentConnection,
}

impl Drop for SubscriptionGuard {
    fn drop(&mut self) {
        if let Some(connection) = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            connection.shutdown();
        }
    }
}

/// A pushed record with what a status request adds to it locally.
fn status_record(port: u16, response: ProtocolResponse) -> StatusEvent {
    let local = cached_vaults_at(&data_dir(), false)
        .and_then(|vaults| Ok((vaults, Journal::new(port).pending()?)));
    match local {
        Ok((vaults, pending)) => StatusEvent::Record(Box::new(Reply::Server {
            response: Box::new(response),
            vaults,
            pending,
        })),
        Err(_) => StatusEvent::Refresh,
    }
}

/// True once the subscription was dropped: its stop sender or output receiver is gone.
fn subscription_ended(
    output: &iced::futures::channel::mpsc::Sender<super::Message>,
    stopped: &std::sync::mpsc::Receiver<()>,
) -> bool {
    output.is_closed()
        || matches!(
            stopped.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        )
}

/// Forward pushed status until the subscription is dropped. Dropping it closes
/// the open connection (see [`SubscriptionGuard`]); every record and reconnect
/// attempt also checks whether anyone still listens.
fn forward_status_events(
    client: &AuthenticatedClient,
    endpoint: u64,
    mut output: iced::futures::channel::mpsc::Sender<super::Message>,
    stopped: &std::sync::mpsc::Receiver<()>,
    current: &CurrentConnection,
) {
    let mut retry = std::time::Duration::from_secs(2);
    while !subscription_ended(&output, stopped) {
        if let Ok(mut events) = client.status_events() {
            *current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = events.shutdown_handle().ok();
            // The guard may have been dropped before the handle was stored.
            if subscription_ended(&output, stopped) {
                return;
            }
            while let Ok(response) = events.recv() {
                if subscription_ended(&output, stopped) {
                    return;
                }
                retry = std::time::Duration::from_secs(2);
                let event = status_record(client.port, response);
                // A full queue means the window is behind; the next record
                // (at the latest the heartbeat) carries the newest status.
                if output
                    .try_send(super::Message::StatusEvent(endpoint, event))
                    .is_err_and(|error| error.is_disconnected())
                {
                    return;
                }
            }
            // The read failed; close the shared handle too, so the server
            // stops streaming to a connection nobody reads during backoff.
            drop(events);
            if let Some(connection) = current
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                connection.shutdown();
            }
        }
        // The subscription was refused or dropped (for example at the service's
        // subscriber limit); the app polls until it can subscribe again.
        if output
            .try_send(super::Message::StatusEvent(endpoint, StatusEvent::Ended))
            .is_err_and(|error| error.is_disconnected())
        {
            return;
        }
        match stopped.recv_timeout(retry) {
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            _ => return,
        }
        retry = (retry * 2).min(std::time::Duration::from_secs(60));
    }
}

#[cfg(test)]
mod status_event_tests {
    use super::*;

    #[test]
    fn dropped_subscription_stops_the_reconnect_thread_without_waiting_out_backoff() {
        // A port nobody listens on: every subscription attempt fails at once.
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let client = AuthenticatedClient::new(port);
        let (output, mut messages) = iced::futures::channel::mpsc::channel(16);
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            forward_status_events(&client, 0, output, &stopped, &CurrentConnection::default());
            done.send(()).unwrap();
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match messages.try_recv() {
                Ok(super::super::Message::StatusEvent(0, StatusEvent::Ended)) => break,
                Ok(_) => {}
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => panic!("no refusal was reported"),
            }
        }
        // The receiver stays open, as when Iced still holds the stream briefly;
        // dropping the stop sender alone must end the 2-second backoff early.
        drop(stop);
        finished
            .recv_timeout(std::time::Duration::from_millis(1500))
            .expect("the subscription thread should exit promptly once dropped");
        drop(messages);
    }
}
