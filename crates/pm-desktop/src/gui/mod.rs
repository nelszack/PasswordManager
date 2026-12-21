//! An Iced client of the existing server, never a second owner of vault state.
mod backend;
mod cloud;
mod connection;
mod discovery;
mod editor;
mod file_picker;
#[cfg(all(
    unix,
    not(any(target_os = "macos", target_os = "ios", target_os = "android"))
))]
mod font_prefetch;
mod generator;
#[rustfmt::skip]
mod icon_chars;
pub mod instance;
mod items;
mod model;
mod presentation;
mod settings;
mod state;
mod styles;
#[cfg(target_os = "linux")]
mod tray;
use pm_service::vault_names;
mod view;
mod website;
mod widgets;
mod workflows;

use backend::{Failure, Reply};
use iced::{Element, Subscription, Task, Theme, keyboard, widget::text_editor};
use model::Draft;
use pm_service::{
    client::AuthenticatedClient,
    config::Config,
    protocol::{RequestEnvelope, ResponseCode, ResponsePayload},
    secret::SecretString,
    types::{
        AttachmentCommand, EntryChanges, EntryUpdate, ItemKind, ListOptions, PasswordType,
        SearchFilter, ServerCommand, SortField, Target, TypedUpdate, UnlockInfo,
    },
    vault::{ItemDetail, ItemSummary},
};
use settings::{Field as SettingsField, SettingsDraft, Toggle as SettingsToggle};
use state::{Editor, GeneratedSecret, Recovery};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

/// How often an idle desktop session checks server status.
const STATUS_INTERVAL: Duration = Duration::from_secs(2);
/// Safety poll while the server pushes changes (it also sends a heartbeat).
const SUBSCRIBED_STATUS_INTERVAL: Duration = Duration::from_secs(30);

/// `open` shows that item once the vault is unlocked (`pm gui --open ID`).
pub fn run(conf: Config, client: AuthenticatedClient, open: Option<usize>) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    pm_service::desktop::detach_private_console();
    #[cfg(target_os = "linux")]
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Err("No desktop display is available. Run pm --help for CLI commands.".into());
    }
    prepare_fonts();
    iced::application(
        move || App::boot(conf.clone(), client.clone(), open),
        App::update_and_publish,
        App::view,
    )
    .title("Password Manager")
    // Icons on buttons, tabs and lists (a 5 KB Material Icons subset).
    .font(include_bytes!("../../../../assets/material-icons.ttf").as_slice())
    .theme(App::theme)
    .scale_factor(App::scale_factor)
    .window(iced::window::Settings {
        size: saved_window_size().unwrap_or(iced::Size::new(1060.0, 760.0)),
        exit_on_close_request: false,
        min_size: Some(iced::Size::new(480.0, 480.0)),
        icon: Some(
            iced::window::icon::from_rgba(
                include_bytes!("../../../../assets/password-manager-64.rgba").to_vec(),
                64,
                64,
            )
            .expect("embedded application icon must contain 64 x 64 RGBA pixels"),
        ),
        #[cfg(target_os = "linux")]
        platform_specific: iced::window::settings::PlatformSpecific {
            application_id: "com.passwordmanager.Pm".into(),
            ..Default::default()
        },
        ..Default::default()
    })
    .centered()
    .subscription(App::subscription)
    .run()
    .map_err(|error| format!("could not open the desktop interface: {error}"))
}

/// Scan the system fonts on a worker thread while the window, renderer and
/// service connection start. The first text layout waits for this scan (the
/// font system is a process-wide `OnceLock`), so overlapping it with the rest
/// of startup brings the first frame forward. When the font files are not yet
/// in the page cache, the scan is bound by disk reads; on Linux they are also
/// read ahead in parallel (see [`font_prefetch`]).
fn prepare_fonts() {
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    font_prefetch::start();
    let _ = std::thread::Builder::new()
        .name("pm-font-scan".into())
        .spawn(|| {
            let _ = iced::advanced::graphics::text::font_system();
        });
}

fn window_size_path() -> Option<std::path::PathBuf> {
    // Unit tests send close messages in-process; they must never touch the real config folder.
    (!cfg!(test)).then(|| pm_service::file::config_dir().join("window.json"))
}

/// The size the window had when it last closed, within sensible bounds.
fn saved_window_size() -> Option<iced::Size> {
    let text = std::fs::read_to_string(window_size_path()?).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    let width = value["width"].as_f64()? as f32;
    let height = value["height"].as_f64()? as f32;
    ((480.0..=8000.0).contains(&width) && (480.0..=8000.0).contains(&height))
        .then(|| iced::Size::new(width, height))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Vault,
    Generator,
    Settings,
    Tools,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FieldTarget {
    id: usize,
    revision: u64,
    index: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Job {
    Connect,
    Attach,
    /// List the vault files; `then_connect` starts or attaches to the service next.
    DiscoverVaults {
        then_connect: bool,
    },
    ReloadSettings,
    OpenSettings,
    /// Reload preferences (clipboard timeouts, generator defaults), then continue.
    Reload(Then),
    UsernameValue,
    UsernameCopied,
    OpenWebsite,
    VaultName,
    Status,
    List,
    SavedList,
    Item,
    RefreshItem(usize, ItemIntent),
    OpenItem(usize, ItemIntent),
    Reveal,
    Field(FieldTarget),
    FieldCopy,
    Unlock,
    SshDecision,
    PasskeyDecision,
    PasskeyPin,
    /// Lock the vault; `close` is the window to close once it is locked.
    Lock {
        close: Option<iced::window::Id>,
    },
    Create,
    Save,
    SaveEditor,
    Favorite(usize),
    /// One step of a bulk change from the item list's selection mode.
    Bulk,
    Delete,
    Copy,
    /// Stop the local service; `restart` starts it again once it stopped.
    Stop {
        restart: bool,
    },
    Reconcile,
    Acknowledge,
    Settings,
    CopyGenerated,
    ConflictReview,
    PickKey,
    PickFile(workflows::Field),
    /// A file chosen for item `id`: to attach (`None`) or to save the
    /// attachment at that index to.
    PickAttachment {
        id: usize,
        save: Option<usize>,
    },
    Attachment(usize),
    Workflow(workflows::Action),
    Local,
    /// Connecting this device to a sync server.
    CloudConnect,
    Cloud,
    CloudList,
    CloudConflicts,
    CloudResolve,
}

impl Job {
    /// Bound to the unlock session it was sent from: the request names that
    /// session, and a reply from another session invalidates the view.
    fn session_scoped(self) -> bool {
        !matches!(
            self,
            Job::Connect
                | Job::Attach
                | Job::Status
                | Job::Lock { .. }
                | Job::Unlock
                | Job::Create
                | Job::Reconcile
                | Job::Stop { .. }
        )
    }

    /// Its reply may name another session than the one it was sent from,
    /// because it opens, replaces or ends that session.
    fn changes_session(self) -> bool {
        !self.session_scoped() || matches!(self, Job::Workflow(action) if action.changes_vault())
    }

    /// Lifecycle work that may replace a request in flight; any other job
    /// waits until the current one finishes.
    fn supersedes_busy(self) -> bool {
        matches!(
            self,
            Job::Lock { .. } | Job::Stop { .. } | Job::Connect | Job::Attach
        )
    }
}

/// What a bulk change does to each selected item.
#[derive(Clone, Debug, PartialEq, Eq)]
enum BulkOp {
    Favorite(bool),
    Tag(String),
    Trash,
}

/// A bulk change: the items still to change, in order.
#[derive(Clone, Debug)]
struct Bulk {
    op: BulkOp,
    queue: std::collections::VecDeque<(usize, u64)>,
    total: usize,
    /// A step's reply could not update the list in place, so reload it at the end.
    reload: bool,
}

/// Selection mode in the item list: the chosen items, the tag typed for
/// "Add tag", and what is being done with them. Leaving selection mode drops
/// all of it.
#[derive(Clone, Debug, Default)]
struct Selection {
    ids: std::collections::BTreeSet<usize>,
    tag: String,
    phase: SelectionPhase,
}

#[derive(Clone, Debug, Default)]
enum SelectionPhase {
    #[default]
    Choosing,
    /// A bulk move to trash waits for confirmation.
    ConfirmTrash,
    /// A bulk change in progress: one request at a time.
    Running(Bulk),
}

impl Selection {
    fn confirming_trash(&self) -> bool {
        matches!(self.phase, SelectionPhase::ConfirmTrash)
    }
    fn bulk(&self) -> Option<&Bulk> {
        match &self.phase {
            SelectionPhase::Running(bulk) => Some(bulk),
            _ => None,
        }
    }
    fn bulk_mut(&mut self) -> Option<&mut Bulk> {
        match &mut self.phase {
            SelectionPhase::Running(bulk) => Some(bulk),
            _ => None,
        }
    }
    /// End a running bulk change, keeping the chosen items.
    fn stop(&mut self) -> Option<Bulk> {
        self.bulk()?;
        match std::mem::take(&mut self.phase) {
            SelectionPhase::Running(bulk) => Some(bulk),
            _ => None,
        }
    }
}

/// Work that must use freshly reloaded preferences, so a setting changed by the
/// CLI or another window applies to the very next action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Generate,
    Save,
    SaveEditor,
    CopyGenerated,
    CopyItem,
    FetchUsername,
    CopyField(FieldTarget),
    Workflow(workflows::Action),
    WatchOtp,
    /// Copy the watched code seen with this secret epoch, unless secrets
    /// were hidden since.
    CopyWatchedOtp(u64),
}

#[derive(Clone, Debug)]
enum Navigate {
    Select(usize),
    New,
    Close,
    Refresh,
    Connect(u16),
}

#[derive(Clone)]
enum Message {
    Tick(Instant),
    /// The operating system switched between light and dark.
    SystemTheme(iced::theme::Mode),
    /// Another launch asked this window to come forward.
    /// Sent by the single-instance listener (Unix) and the tray (Linux).
    #[cfg_attr(not(unix), allow(dead_code))]
    Raise(instance::Request),
    /// Quit from the tray menu; asks first like closing the window. The tray is Linux-only.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Quit,
    /// Escape: close the topmost panel or confirmation, and hide secrets.
    Escape,
    /// Show or hide the master password while typing it.
    RevealMaster(bool),
    /// Pushed server status, from the subscription of this endpoint generation.
    StatusEvent(u64, backend::StatusEvent),
    Cloud(pm_service::cloud::Action),
    CloudToken(SecretString),
    CloudVault(String),
    CloudChoice(u64, String, pm_service::cloud::Side),
    CloudChooseAll(pm_service::cloud::Side),
    /// Ask (true) or stop asking whether to delete the open vault's recovery copies.
    ConfirmRecoveryCleanup(bool),
    ResolveCloud,
    /// Verify the server address and credential, then save both.
    ConnectCloud,
    Finished(u64, Job, Arc<Result<Reply, Failure>>),
    Connect,
    RefreshVaults,
    ReloadSettings,
    ConnectionPort(String),
    UseConnectionPort,
    Tab(Tab),
    Search(String),
    Navigate(Navigate),
    Discard,
    KeepEditing,
    Vault(String),
    VaultName(String),
    RenameVault,
    CopyUsername,
    /// Copy the open item's current one-time code.
    CopyOtp,
    /// Select the next (`true`) or previous matching item in the list.
    SelectAdjacent(bool),
    /// Reset the search, type, tag, and favorites filters.
    ClearFilters,
    /// Turn the item list's selection mode on or off.
    ToggleSelecting,
    /// Select or unselect one item in selection mode.
    SelectItem(usize),
    /// Select every item the list currently shows.
    SelectAllShown,
    BulkTag(String),
    /// Start a bulk change (trash asks first).
    BulkStart(BulkOp),
    BulkConfirm,
    BulkCancel,
    /// Show or hide the open item's notes.
    ToggleNotes,
    /// Run the vault search over every detail (Tools → Advanced search).
    SearchEverything,
    /// Open a Settings section.
    OpenSettings(presentation::SettingsSection),
    OpenWebsite(usize),
    Master(SecretString),
    ConfirmMaster(SecretString),
    /// Fill both master password fields with a generated passphrase.
    SuggestMaster,
    KeyPath(SecretString),
    UnlockTimeout(String),
    BrowseKey,
    Creating(bool),
    Unlock,
    /// Allow (`true`) or refuse a waiting SSH agent signature.
    SshDecision(String, bool),
    /// The master password or passkey PIN for a waiting passkey request.
    PasskeySecret(SecretString),
    /// Confirm (`true`, with the typed secret) or refuse a passkey request.
    PasskeyDecision(String, bool),
    PinNew(SecretString),
    PinConfirm(SecretString),
    /// Save the typed passkey PIN, or remove it (`false`).
    SavePasskeyPin(bool),
    DismissFormatNotice,
    Create,
    Lock,
    Stop,
    Edit,
    Name(String),
    Username(String),
    Kind(ItemKind),
    Password(SecretString),
    ShowEditorSecret(bool),
    ReplacePassword(bool),
    CopyPolicy(model::ClipboardPolicy),
    AddField,
    TemplateValue(&'static str, bool, SecretString),
    FieldName(usize, String),
    FieldValue(usize, SecretString),
    FieldSecret(usize, bool),
    RemoveField(usize),
    MultilineSecret(bool),
    SecretEdit(text_editor::Action),
    Url(usize, String),
    Tags(String),
    Favorite(bool),
    /// Star or unstar the open item without entering the editor.
    ToggleFavorite,
    AddAttachment,
    /// Save the open item's attachment at this index.
    SaveAttachment(usize),
    RemoveAttachment(usize),
    ConfirmRemoveAttachment,
    CancelRemoveAttachment,
    FilterTag(Option<String>),
    FilterFavorites(bool),
    AddUrl,
    RemoveUrl(usize),
    Notes(text_editor::Action),
    Save,
    SaveAndEdit,
    Reveal,
    RevealField(FieldTarget),
    HideField(FieldTarget),
    CopyField(FieldTarget),
    HideSecrets,
    Copy,
    Delete,
    CancelDelete,
    ConfirmDelete,
    UndoDelete,
    Reconcile,
    Acknowledge,
    GeneratorLength(String),
    Passphrase(bool),
    Words(String),
    Generate,
    CopyGenerated,
    ShowGenerated(bool),
    UseGenerated,
    ConfirmGenerated,
    CancelGenerated,
    ReviewConflict,
    ReapplyConflict,
    CloseRequested(iced::window::Id),
    ConfirmClose,
    CancelClose,
    /// Lock (`true`) or keep the vault unlocked, then close the asking window.
    CloseWindow(bool),
    CloseBehavior(pm_service::config::CloseAction),
    SettingChanged(SettingsField, String),
    SettingToggled(SettingsToggle, bool),
    SaveSettings,
    ResetSettings,
    CancelResetSettings,
    ConfirmResetSettings,
    FocusNext(bool),
    FocusSearch,
    ScrollFocus(Vec<(iced::advanced::widget::Id, f32)>),
    DismissNotice,
    Resize(iced::Size),
    Disclosure(presentation::Disclosure),
    FilterKind(Option<ItemKind>),
    ItemPage(usize),
    SortItems(bool),
    ScrollPane(String, f32),
    ListViewport(f32, f32),
    MoveListFocus(usize, bool),
    /// More of the list after its first page: endpoint, session, load and reply.
    ListRest(u64, String, u64, Arc<Result<Reply, Failure>>),
    FocusOutsideList(bool),
    SettingsSection(presentation::SettingsSection),
    Appearance(pm_service::config::Appearance),
    InterfaceScale(u16),
    OpenTools(workflows::Section),
    OpenFileTool(workflows::FileOperation),
    ConfirmStop(bool),
    /// Stop and start the local service so saved settings apply.
    Restart,
    Workflow(workflows::Event),
    OpenToolItem(usize),
    OpenItemTools(usize),
    Generator(generator::Event),
}

impl std::fmt::Debug for Message {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Text-editor actions contain plaintext inserts, unlike SecretString.
        // Never let Iced diagnostics format credential or note input events.
        formatter
            .debug_struct("DesktopMessage")
            .field("variant", &std::mem::discriminant(self))
            .finish_non_exhaustive()
    }
}

/// A vault being created, named and opened in one flow: the name to save
/// and the credentials that unlock it once the server reports its file.
struct Creation {
    key: pm_service::types::PasswordType,
    name: String,
}

/// An attachment the person asked to remove, bound to the item revision it
/// was shown on so a confirmation can never apply to another item.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AttachmentRemoval {
    id: usize,
    revision: u64,
    name: String,
}

impl AttachmentRemoval {
    fn shown_on(&self, item: &ItemDetail, name: &str) -> bool {
        self.id == item.id && self.revision == item.revision && self.name == name
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum RequestState {
    #[default]
    Idle,
    /// A user operation: other work waits, and the status bar shows `label`.
    Busy {
        job: Job,
        label: String,
        started: Instant,
    },
    /// Fetching a secret to show; focus loss or Escape cancels it.
    Revealing,
    /// A passive read (status or a watch) that any user action replaces.
    Polling,
}

impl RequestState {
    fn busy(job: Job, label: impl Into<String>) -> Self {
        Self::Busy {
            job,
            label: label.into(),
            started: Instant::now(),
        }
    }
}
/// The status bar message. The few notices that later logic reacts to carry
/// a [`NoticeKind`]; any other write, including an edit of the text, makes
/// the notice plain again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Notice {
    text: String,
    kind: NoticeKind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum NoticeKind {
    #[default]
    Plain,
    /// A generated secret is ready; replaced when it expires.
    GeneratedReady,
    /// Settings were reloaded from disk; dropped by the next settings read.
    SettingsReloaded,
}

impl Notice {
    fn tagged(kind: NoticeKind, text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            kind,
        }
    }
    fn kind(&self) -> NoticeKind {
        self.kind
    }
}

impl std::ops::Deref for Notice {
    type Target = String;
    fn deref(&self) -> &String {
        &self.text
    }
}

impl std::ops::DerefMut for Notice {
    fn deref_mut(&mut self) -> &mut String {
        self.kind = NoticeKind::Plain;
        &mut self.text
    }
}

impl From<String> for Notice {
    fn from(text: String) -> Self {
        Self::tagged(NoticeKind::Plain, text)
    }
}

impl From<&str> for Notice {
    fn from(text: &str) -> Self {
        Self::tagged(NoticeKind::Plain, text)
    }
}

impl std::fmt::Display for Notice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl PartialEq<&str> for Notice {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemIntent {
    View,
    Edit,
}

struct App {
    connection: connection::State,
    generation: generator::State,
    cloud: cloud::State,
    names: vault_names::Names,
    ui: presentation::State,
    conf: Config,
    tab: Tab,
    /// The item list, open item and selection of the vault session on screen.
    vault: presentation::VaultView,
    serial: u64,
    request_state: RequestState,
    notice: Notice,
    warning: Option<String>,
    recovery: Recovery,
    settings: SettingsDraft,
    vault_revision: Option<u64>,
    confirm_reset_settings: bool,
    workspace: workflows::State,
}

impl App {
    fn new(conf: Config, client: AuthenticatedClient) -> Self {
        Self {
            connection: connection::State {
                connection_port: client.port.to_string(),
                client,
                running: false,
                session: None,
                vaults: vec![],
                vault: conf.unlock.vault_id.clone(),
                master: SecretString::default(),
                confirmation: SecretString::default(),
                key_path: SecretString::default(),
                unlock_timeout: conf.unlock.timeout.to_string(),
                creating: false,
                creation: None,
                last_status: Instant::now(),
                feed: connection::StatusFeed::Polling,
                endpoint: 0,
                status_record: None,
                prefetched: connection::Prefetched::default(),
            },
            generation: generator::State {
                length: conf.genpass.length.to_string(),
                passphrase: false,
                words: pm_service::password::DEFAULT_WORDS.to_string(),
                value: GeneratedSecret::default(),
                stats: String::new(),
                options: generator::Options::default(),
            },
            cloud: cloud::State {
                token: SecretString::default(),
                vaults: vec![],
                vault: None,
                review: None,
                choices: vec![],
                confirm_recovery_cleanup: false,
            },
            ui: presentation::State::default(),
            names: vault_names::Names::default(),
            settings: SettingsDraft::from(&conf),
            vault_revision: None,
            conf,
            tab: Tab::Vault,
            vault: presentation::VaultView::default(),
            serial: 0,
            request_state: RequestState::Idle,
            notice: "Connecting to the vault server…".into(),
            warning: None,
            recovery: Recovery::Clear,
            confirm_reset_settings: false,
            workspace: workflows::State::default(),
        }
    }

    fn boot(
        conf: Config,
        client: AuthenticatedClient,
        open: Option<usize>,
    ) -> (Self, Task<Message>) {
        let mut app = Self::new(conf, client);
        app.ui.open_after_unlock = open;
        let task = app.launch(
            Job::DiscoverVaults { then_connect: true },
            backend::discover_vaults,
        );
        (
            app,
            Task::batch([task, iced::system::theme().map(Message::SystemTheme)]),
        )
    }

    fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            iced::time::every(self.tick_interval()).map(Message::Tick),
            iced::system::theme_changes().map(Message::SystemTheme),
            Subscription::run(instance::requests),
            #[cfg(target_os = "linux")]
            Subscription::run(tray::events),
            self.status_subscription(),
            self.expiry_subscription(),
            iced::event::listen_with(|event, status, _| match event {
                iced::Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                    match key {
                        keyboard::Key::Named(keyboard::key::Named::Tab)
                            if status == iced::event::Status::Ignored =>
                        {
                            Some(Message::FocusNext(modifiers.shift()))
                        }
                        keyboard::Key::Named(keyboard::key::Named::Escape) => Some(Message::Escape),
                        // Arrow keys move through the item list unless a control
                        // (a text editor, list, or slider) used them.
                        keyboard::Key::Named(
                            named @ (keyboard::key::Named::ArrowDown
                            | keyboard::key::Named::ArrowUp),
                        ) if status == iced::event::Status::Ignored
                            && !modifiers.command()
                            && !modifiers.alt() =>
                        {
                            Some(Message::SelectAdjacent(
                                named == keyboard::key::Named::ArrowDown,
                            ))
                        }
                        keyboard::Key::Character(c)
                            if modifiers.command() && c.eq_ignore_ascii_case("l") =>
                        {
                            Some(Message::Lock)
                        }
                        keyboard::Key::Character(c)
                            if modifiers.command()
                                && modifiers.shift()
                                && c.eq_ignore_ascii_case("c") =>
                        {
                            Some(Message::CopyUsername)
                        }
                        keyboard::Key::Character(c)
                            if modifiers.command()
                                && modifiers.shift()
                                && c.eq_ignore_ascii_case("o") =>
                        {
                            Some(Message::OpenWebsite(0))
                        }
                        keyboard::Key::Character(c)
                            if modifiers.command()
                                && modifiers.shift()
                                && c.eq_ignore_ascii_case("p") =>
                        {
                            Some(Message::Copy)
                        }
                        keyboard::Key::Character(c)
                            if modifiers.command()
                                && modifiers.shift()
                                && c.eq_ignore_ascii_case("t") =>
                        {
                            Some(Message::CopyOtp)
                        }
                        keyboard::Key::Character(c) if modifiers.command() => match c
                            .to_lowercase()
                            .as_str()
                        {
                            "f" => Some(Message::FocusSearch),
                            "n" => Some(Message::Navigate(Navigate::New)),
                            "s" => Some(Message::Save),
                            "e" => Some(Message::Edit),
                            "r" => Some(Message::Navigate(Navigate::Refresh)),
                            "1" => Some(Message::Tab(Tab::Vault)),
                            "2" => Some(Message::Tab(Tab::Generator)),
                            "3" => Some(Message::Tab(Tab::Tools)),
                            "4" => Some(Message::Tab(Tab::Settings)),
                            "/" => Some(Message::Disclosure(presentation::Disclosure::Shortcuts)),
                            _ => None,
                        },
                        _ => None,
                    }
                }
                _ => None,
            }),
            iced::event::listen_with(|event, _, id| match event {
                iced::Event::Window(iced::window::Event::CloseRequested) => {
                    Some(Message::CloseRequested(id))
                }
                iced::Event::Window(iced::window::Event::Unfocused) => Some(Message::HideSecrets),
                iced::Event::Window(iced::window::Event::Resized(size)) => {
                    Some(Message::Resize(size))
                }
                _ => None,
            }),
        ])
    }

    /// One-second ticks only while something on screen counts down or
    /// expires; otherwise tick at the status-poll cadence to avoid idle redraws.
    /// A status request in flight does not count: its reply arrives as a
    /// message, so switching timers for it would only recreate the subscription.
    fn tick_interval(&self) -> Duration {
        let timed = self.busy()
            || self.connection.feed.deferred()
            // A shown one-time code counts down its remaining seconds.
            || self.workspace.result_until.is_some()
            || self.workspace.watch.is_active()
            || self.workspace.duo.result.is_some();
        if timed {
            Duration::from_secs(1)
        } else {
            self.status_interval()
        }
    }
    /// Revealed secrets and generated values show no countdown: instead of
    /// one-second ticks, wake once at the nearest deadline to hide them.
    fn expiry_subscription(&self) -> Subscription<Message> {
        let deadline = [self.vault.reveal_until, self.generation.value.deadline()]
            .into_iter()
            .flatten()
            .min();
        match deadline {
            Some(deadline) => Subscription::run_with(deadline, |deadline| {
                let deadline = *deadline;
                iced::futures::stream::once(async move {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    Message::Tick(Instant::now())
                })
            }),
            None => Subscription::none(),
        }
    }
    /// Pushed status needs only an occasional safety poll.
    fn status_interval(&self) -> Duration {
        if self.connection.feed.subscribed() {
            SUBSCRIBED_STATUS_INTERVAL
        } else {
            STATUS_INTERVAL
        }
    }
    /// Pushed status from a running server; polling remains the fallback.
    fn status_subscription(&self) -> Subscription<Message> {
        if !self.connection.running {
            return Subscription::none();
        }
        Subscription::run_with(
            backend::EventSource {
                endpoint: self.connection.endpoint,
                port: self.connection.client.port,
                token_path: self.connection.client.token_path.clone(),
            },
            backend::status_events,
        )
    }
    fn busy(&self) -> bool {
        matches!(
            self.request_state,
            RequestState::Busy { .. } | RequestState::Revealing
        )
    }
    fn polling(&self) -> bool {
        self.request_state == RequestState::Polling
    }

    /// Start `job`; its reply arrives as [`Message::Finished`]. While a user
    /// operation runs, only lifecycle work may replace it, so its reply is
    /// never dropped by an unrelated request.
    fn launch(
        &mut self,
        job: Job,
        work: impl FnOnce() -> Result<Reply, Failure> + Send + 'static,
    ) -> Task<Message> {
        if self.busy() && !job.supersedes_busy() {
            return Task::none();
        }
        // Passive reads must not disable focused inputs or drop typing.
        // A user operation supersedes them via its newer serial number.
        let state = match job {
            Job::Status
            | Job::Workflow(workflows::Action::WatchOtp | workflows::Action::Requests) => {
                RequestState::Polling
            }
            // Opening a website in the browser blocks nothing.
            Job::OpenWebsite => RequestState::Idle,
            Job::Reveal
            | Job::Field(_)
            | Job::Reload(Then::WatchOtp | Then::Workflow(workflows::Action::ShowOtp(true))) => {
                RequestState::Revealing
            }
            _ => RequestState::busy(job, self.progress_label(job)),
        };
        let serial = self.begin(state);
        if !self.polling() {
            self.ui.notice_error = false;
        }
        Task::perform(
            async move {
                tokio::task::spawn_blocking(work).await.unwrap_or_else(|_| {
                    Err(Failure::from(
                        "The desktop operation could not finish. Inspect the vault before \
                         retrying any change."
                            .to_owned(),
                    ))
                })
            },
            move |result| Message::Finished(serial, job, Arc::new(result)),
        )
    }

    /// Enter `state` for a new request and return its serial number; older
    /// replies are ignored from now on.
    fn begin(&mut self, state: RequestState) -> u64 {
        self.serial += 1;
        self.request_state = state;
        self.serial
    }

    /// A local step, such as a system file chooser, that holds other work
    /// until its reply arrives.
    fn begin_local(&mut self, job: Job) -> u64 {
        self.begin(RequestState::busy(job, "Waiting for the file chooser…"))
    }

    /// Drop the reply of the request in flight if its state matches.
    fn cancel_if(&mut self, matches: impl FnOnce(&RequestState) -> bool) {
        if matches(&self.request_state) {
            self.begin(RequestState::Idle);
        }
    }

    fn progress_label(&self, job: Job) -> String {
        match job {
            Job::Save | Job::SaveEditor => "Saving item…".into(),
            Job::Favorite(_) => "Updating favorites…".into(),
            Job::Bulk => self
                .vault
                .selection
                .as_ref()
                .and_then(Selection::bulk)
                .map_or_else(
                    || "Updating items…".into(),
                    |bulk| {
                        format!(
                            "Updating item {} of {}…",
                            bulk.total - bulk.queue.len(),
                            bulk.total
                        )
                    },
                ),
            Job::Attachment(_) => "Updating attachments…".into(),
            Job::Unlock => "Unlocking vault…".into(),
            Job::Create => "Creating encrypted vault…".into(),
            Job::ConflictReview => "Loading the latest version for comparison…".into(),
            Job::Settings => "Saving settings…".into(),
            Job::CloudConnect => "Checking the sync server and credential…".into(),
            Job::Reload(Then::Generate) => "Loading generation preferences…".into(),
            Job::Copy
            | Job::CopyGenerated
            | Job::FieldCopy
            | Job::Reload(Then::CopyGenerated | Then::CopyItem) => {
                "Copying with timed clipboard cleanup…".into()
            }
            Job::Workflow(action) => format!("{}…", action.confirm_label()),
            Job::Connect | Job::Attach => "Connecting to the local vault service…".into(),
            _ => "Working…".into(),
        }
    }

    fn reload_then(&mut self, then: Then) -> Task<Message> {
        self.launch(Job::Reload(then), backend::reload_settings)
    }

    fn resume(&mut self, then: Then) -> Task<Message> {
        match then {
            Then::Generate => self.generate(),
            Then::Save => self.save_item(Job::Save),
            Then::SaveEditor => self.save_item(Job::SaveEditor),
            Then::CopyGenerated => self.copy_generated(),
            Then::CopyItem => self.copy_item(),
            Then::FetchUsername => self.fetch_username(),
            Then::CopyField(target) => match self.custom_field_command(target, true) {
                Ok((command, revision)) => self.request(Job::FieldCopy, command, Some(revision)),
                Err(error) => {
                    self.report_error(error);
                    Task::none()
                }
            },
            Then::Workflow(action) => self.workflow(workflows::Event::Run(action)),
            Then::WatchOtp => {
                self.workflow(workflows::Event::Toggle(workflows::Toggle::WatchOtp, true))
            }
            Then::CopyWatchedOtp(secret_epoch) => self.copy_watched_otp(secret_epoch),
        }
    }

    fn connect(&mut self) -> Task<Message> {
        let client = self.connection.client.clone();
        self.connection.last_status = Instant::now();
        self.launch(Job::Connect, move || backend::connect(&client))
    }

    fn request(
        &mut self,
        job: Job,
        command: ServerCommand,
        revision: Option<u64>,
    ) -> Task<Message> {
        let envelope = self.envelope(job, command, revision);
        let client = self.connection.client.clone();
        self.launch(job, move || backend::request(&client, envelope))
    }

    /// The request for `job`, bound to the current session when it is session scoped.
    fn envelope(&self, job: Job, command: ServerCommand, revision: Option<u64>) -> RequestEnvelope {
        let mut envelope = RequestEnvelope::new(command);
        if job.session_scoped() {
            envelope.expected_session = self.connection.session.clone();
        }
        envelope.expected_revision = revision;
        envelope
    }

    fn status(&mut self) -> Task<Message> {
        self.connection.last_status = Instant::now();
        if let Some(reply) = self.connection.prefetched.status.take() {
            let serial = self.begin(RequestState::Polling);
            return self.finish(serial, Job::Status, Arc::new(Ok(reply)));
        }
        self.request(Job::Status, ServerCommand::Status, None)
    }

    fn hide_secrets(&mut self) {
        self.ui.editor_show_secret = false;
        self.ui.notes_visible = false;
        self.workspace.hide_secrets();
        if let Some(draft) = self.vault.editor.as_mut() {
            // Multiline input is deliberately visible while editing. Focus
            // loss and Escape must mask it just like a revealed stored secret.
            draft.multiline = false;
            draft.secret_editor = text_editor::Content::new();
        }
        // Focus loss/Escape can arrive before a reveal or OTP settings
        // preflight completes. Neither may dispatch new secret work later.
        self.cancel_if(|state| *state == RequestState::Revealing);
        self.vault.reveal_until = None;
        self.generation.value.set_visible(false);
        if let Some(item) = self.vault.item.as_mut() {
            item.password = None;
            for field in &mut item.fields {
                if field.secret {
                    field.value = None;
                }
            }
        }
    }

    fn clear_vault(&mut self) {
        self.cloud.review = None;
        self.cloud.choices.clear();
        self.hide_secrets();
        self.connection.session = None;
        // The next status record applies in full, even if it repeats the last.
        self.connection.status_record = None;
        self.workspace.clear_vault();
        // Items, filters, the open item, selections, confirmations and PINs
        // belong to one session: none of them carry over.
        self.vault = presentation::VaultView::default();
        self.ui.transfer_generated = false;
        self.ui.confirm_stop = false;
        self.connection.creation = None;
        self.connection.master.zeroize();
        self.connection.confirmation.zeroize();
        self.ui.master_error = None;
        self.ui.suggested_master = None;
        self.ui.master_strength = None;
        self.connection.key_path.zeroize();
        self.generation.value.clear();
        self.generation.stats.clear();
        self.generation.options.check.zeroize();
        self.generation.options.assessment.clear();
    }

    fn cancel_passive_read(&mut self) {
        self.cancel_if(|state| *state == RequestState::Polling);
    }

    fn report_error(&mut self, message: impl Into<String>) {
        self.notice = message.into().into();
        self.ui.notice_error = true;
    }

    fn writes_allowed(&self) -> bool {
        !self.busy() && self.recovery.id().is_none()
    }

    fn copying_allowed(&self) -> bool {
        self.writes_allowed() && self.conf.clipboard.timeout > 0
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        if edits_draft(&message) && self.vault.editor.is_some() && !self.busy() {
            self.workspace.prepared = None;
        }
        match message {
            Message::CloseRequested(id) => return self.request_close(id),
            Message::CancelClose => self.ui.close.cancel(),
            Message::CloseWindow(lock) => {
                if let presentation::CloseFlow::ChooseLock(id) = self.ui.close {
                    self.ui.close = presentation::CloseFlow::Open;
                    return self.close_window(id, lock);
                }
            }
            Message::ConfirmClose => {
                if let presentation::CloseFlow::ConfirmDiscard(id) = self.ui.close {
                    // Discarding the draft still follows the lock-on-close policy.
                    self.ui.close = presentation::CloseFlow::Open;
                    return self.close_by_policy(id);
                }
            }
            message @ (Message::Cloud(..)
            | Message::CloudChoice(..)
            | Message::CloudChooseAll(..)
            | Message::ConfirmRecoveryCleanup(..)
            | Message::ResolveCloud
            | Message::CloudToken(..)
            | Message::CloudVault(..)
            | Message::ConnectCloud) => return self.update_cloud(message),
            Message::Finished(serial, job, result) => return self.finish(serial, job, result),
            Message::ListRest(endpoint, session, generation, result) => {
                return self.complete_list_rest(endpoint, &session, generation, &result);
            }
            Message::StatusEvent(endpoint, event) => return self.status_event(endpoint, event),
            Message::Tick(now) => return self.tick(now),
            Message::Lock if self.connection.running => {
                // Invalidate older completions immediately, even if a request is in flight.
                self.clear_vault();
                self.notice.clear();
                return self.request(Job::Lock { close: None }, ServerCommand::Lock(true), None);
            }
            Message::HideSecrets => self.hide_secrets(),
            Message::Escape => {
                self.hide_secrets();
                self.ui.master_visible = false;
                // Close the topmost transient panel, newest first.
                if self.ui.shortcuts {
                    self.ui.shortcuts = false;
                } else if self.ui.close.asking() {
                    self.ui.close.cancel();
                } else if self.vault.delete_confirm {
                    self.vault.delete_confirm = false;
                } else if self.vault.remove_attachment.is_some() {
                    self.vault.remove_attachment = None;
                } else if self.ui.confirm_stop {
                    self.ui.confirm_stop = false;
                }
            }
            Message::RevealMaster(visible) => self.ui.master_visible = visible,
            Message::ListViewport(y, height) => {
                self.vault.scroll_y = y;
                self.vault.viewport_height = height;
            }
            Message::MoveListFocus(id, backwards) => return self.move_list_focus(id, backwards),
            // Only rows near the visible part of the list exist, so Tab from a row
            // moves to the next row of the page itself (see `move_list_focus`).
            Message::FocusNext(backwards) if self.tab == Tab::Vault => {
                let rows = self
                    .page_rows()
                    .into_iter()
                    .map(|id| (view::item_row_id(id), id));
                return widgets::tab_from_list(backwards, rows.collect());
            }
            Message::FocusNext(backwards) => {
                return self.update(Message::FocusOutsideList(backwards));
            }
            Message::FocusOutsideList(backwards) => {
                let focus = if backwards {
                    iced::widget::operation::focus_previous()
                } else {
                    iced::widget::operation::focus_next()
                };
                return focus.chain(widgets::ensure_focus_visible());
            }
            Message::ScrollFocus(offsets) => {
                return Task::batch(offsets.into_iter().map(|(id, delta)| {
                    iced::widget::operation::scroll_by(
                        id,
                        iced::widget::operation::AbsoluteOffset { x: 0.0, y: delta },
                    )
                }));
            }
            Message::ScrollPane(id, y) => {
                return iced::widget::operation::scroll_by(
                    id,
                    iced::widget::operation::AbsoluteOffset { x: 0.0, y },
                );
            }
            Message::Resize(size) => {
                self.ui.width = size.width;
                self.ui.height = size.height;
            }
            Message::DismissFormatNotice => self.ui.format_notice = None,
            Message::SystemTheme(mode) => {
                self.ui.system_light = mode == iced::theme::Mode::Light;
            }
            Message::Quit => {
                return iced::window::latest()
                    .and_then(|id| Task::done(Message::CloseRequested(id)));
            }
            Message::Raise(request) => {
                let raise = iced::window::latest().and_then(iced::window::gain_focus);
                self.ui.shortcuts = false;
                if self.busy() {
                    // Never replace the request in flight (its reply would be
                    // dropped): come forward, and open the item once it finishes.
                    if let instance::Request::Open(id) = request {
                        self.ui.open_after_unlock = Some(id);
                    }
                    return raise;
                }
                // Locked: the password field. Search: the vault search.
                let focus = if self.connection.session.is_none() && self.connection.running {
                    self.tab = Tab::Vault;
                    if let instance::Request::Open(id) = request {
                        self.ui.open_after_unlock = Some(id);
                    }
                    iced::widget::operation::focus("master-password")
                } else if request == instance::Request::Search && self.connection.session.is_some()
                {
                    self.focus_search()
                } else if let instance::Request::Open(id) = request {
                    self.tab = Tab::Vault;
                    if self.connection.session.is_none() {
                        // Service stopped: open the item after it starts and unlocks.
                        self.ui.open_after_unlock = Some(id);
                        return raise;
                    }
                    return raise.chain(self.navigate(Navigate::Select(id)));
                } else {
                    Task::none()
                };
                return raise.chain(focus);
            }
            Message::DismissNotice => {
                self.vault.undo_trash = None;
                self.notice.clear();
                self.ui.notice_error = false;
            }
            _ if self.busy() => return Task::none(),
            Message::Disclosure(section) => self.toggle_disclosure(section),
            message @ (Message::CancelDelete
            | Message::ConfirmDelete
            | Message::Copy
            | Message::CopyField(..)
            | Message::CopyUsername
            | Message::SelectAdjacent(..)
            | Message::ClearFilters
            | Message::ToggleSelecting
            | Message::SelectItem(..)
            | Message::SelectAllShown
            | Message::BulkTag(..)
            | Message::BulkStart(..)
            | Message::BulkConfirm
            | Message::BulkCancel
            | Message::Delete
            | Message::FilterKind(..)
            | Message::FilterTag(..)
            | Message::FilterFavorites(..)
            | Message::ToggleFavorite
            | Message::AddAttachment
            | Message::SaveAttachment(..)
            | Message::RemoveAttachment(..)
            | Message::ConfirmRemoveAttachment
            | Message::CancelRemoveAttachment
            | Message::HideField(..)
            | Message::ItemPage(..)
            | Message::Navigate(..)
            | Message::OpenWebsite(..)
            | Message::ReapplyConflict
            | Message::Reveal
            | Message::RevealField(..)
            | Message::ReviewConflict
            | Message::Search(..)
            | Message::SortItems(..)
            | Message::UndoDelete) => return self.update_items(message),
            Message::ConfirmStop(value) => self.ui.confirm_stop = value,
            message @ (Message::SettingsSection(..)
            | Message::Appearance(..)
            | Message::CloseBehavior(..)
            | Message::InterfaceScale(..)
            | Message::SettingChanged(..)
            | Message::SettingToggled(..)
            | Message::SaveSettings
            | Message::ResetSettings
            | Message::CancelResetSettings
            | Message::ConfirmResetSettings) => return self.update_settings(message),
            Message::FocusSearch if self.connection.session.is_some() => {
                return self.focus_search();
            }
            Message::OpenFileTool(operation) => {
                self.ui.shortcuts = false;
                return self.open_tools(workflows::Event::FileOperation(operation));
            }
            Message::OpenTools(section) => {
                self.ui.shortcuts = false;
                return self.open_tools(workflows::Event::Section(section));
            }
            Message::Workflow(workflows::Event::Run(action))
                if matches!(
                    action,
                    workflows::Action::ShowOtp(true)
                        | workflows::Action::Import
                        | workflows::Action::PreviewImport
                ) =>
            {
                return self.reload_then(Then::Workflow(action));
            }
            Message::Workflow(workflows::Event::Toggle(workflows::Toggle::WatchOtp, true)) => {
                return self.reload_then(Then::WatchOtp);
            }
            Message::Workflow(event) => return self.workflow(event),
            message @ (Message::Generator(..)
            | Message::GeneratorLength(..)
            | Message::Passphrase(..)
            | Message::Words(..)
            | Message::Generate
            | Message::ShowGenerated(..)
            | Message::UseGenerated
            | Message::CancelGenerated
            | Message::ConfirmGenerated
            | Message::CopyGenerated) => return self.update_generator(message),
            Message::OpenToolItem(id) => {
                self.tab = Tab::Vault;
                return self.navigate(Navigate::Select(id));
            }
            Message::OpenItemTools(id) => return self.open_item_tools(id),
            Message::ToggleNotes => self.ui.notes_visible = !self.ui.notes_visible,
            Message::SearchEverything => {
                self.workspace.search.query = self.vault.query.clone();
                return self.open_tools(workflows::Event::Section(workflows::Section::Search));
            }
            Message::OpenSettings(section) => {
                self.ui.shortcuts = false;
                let task = self.switch_tab(Tab::Settings);
                return task.chain(self.update(Message::SettingsSection(section)));
            }
            Message::CopyOtp
                if self.tab == Tab::Vault
                    && self.vault.editor.is_none()
                    && self.vault.item.as_ref().is_some_and(|item| item.has_totp) =>
            {
                return self.update(Message::Workflow(workflows::Event::Run(
                    workflows::Action::ShowOtp(true),
                )));
            }
            message @ (Message::Connect
            | Message::RefreshVaults
            | Message::ReloadSettings
            | Message::ConnectionPort(..)
            | Message::UseConnectionPort
            | Message::Vault(..)
            | Message::Master(..)
            | Message::ConfirmMaster(..)
            | Message::SuggestMaster
            | Message::KeyPath(..)
            | Message::UnlockTimeout(..)
            | Message::BrowseKey
            | Message::Creating(..)
            | Message::Unlock
            | Message::SshDecision(..)
            | Message::PasskeySecret(..)
            | Message::PasskeyDecision(..)
            | Message::PinNew(..)
            | Message::PinConfirm(..)
            | Message::SavePasskeyPin(..)
            | Message::Create
            | Message::Stop
            | Message::Restart) => return self.update_connection(message),
            Message::Tab(tab) => return self.switch_tab(tab),
            Message::Discard => {
                let destination = self.vault.editor.take_deferred();
                self.vault.editor = Editor::Closed;
                if let Some(destination) = destination {
                    return self.navigate(destination);
                }
            }
            Message::KeepEditing => {
                self.vault.editor.take_deferred();
            }
            Message::VaultName(value) => self.ui.vault_name = value,
            Message::RenameVault if self.writes_allowed() => {
                if let Some(id) = self.connection.vault.clone() {
                    let label = self.ui.vault_name.clone();
                    return self.launch(Job::VaultName, move || {
                        backend::save_vault_name(&id, &label)
                    });
                }
            }
            message @ (Message::Edit
            | Message::Name(..)
            | Message::TemplateValue(..)
            | Message::AddField
            | Message::FieldName(..)
            | Message::FieldValue(..)
            | Message::FieldSecret(..)
            | Message::RemoveField(..)
            | Message::ShowEditorSecret(..)
            | Message::MultilineSecret(..)
            | Message::SecretEdit(..)
            | Message::Username(..)
            | Message::Kind(..)
            | Message::Password(..)
            | Message::CopyPolicy(..)
            | Message::ReplacePassword(..)
            | Message::Url(..)
            | Message::Tags(..)
            | Message::Favorite(..)
            | Message::AddUrl
            | Message::RemoveUrl(..)
            | Message::Notes(..)) => return self.update_editor(message),
            Message::SaveAndEdit
                if self.writes_allowed()
                    && self
                        .vault
                        .editor
                        .as_ref()
                        .is_some_and(|draft| draft.id.is_some()) =>
            {
                self.workspace.prepared = None;
                return self.reload_then(Then::SaveEditor);
            }
            Message::Save if self.writes_allowed() && self.tab == Tab::Settings => {
                return self.update(Message::SaveSettings);
            }
            Message::Save
                if self.writes_allowed()
                    && self.tab == Tab::Vault
                    && self.vault.editor.is_some() =>
            {
                self.workspace.prepared = None;
                return self.reload_then(Then::Save);
            }
            Message::Reconcile => {
                if let Some(id) = self.recovery.id() {
                    return self.request(
                        Job::Reconcile,
                        ServerCommand::OperationStatus(id.clone()),
                        None,
                    );
                }
            }
            Message::Acknowledge if self.recovery.reviewed() => {
                if let Some(id) = self.recovery.id().cloned() {
                    let client = self.connection.client.clone();
                    return self
                        .launch(Job::Acknowledge, move || backend::acknowledge(&client, &id));
                }
            }
            _ => {}
        }
        Task::none()
    }

    /// Ask before closing over a request in flight or unsaved edits.
    pub(super) fn request_close(&mut self, id: iced::window::Id) -> Task<Message> {
        if matches!(self.ui.close, presentation::CloseFlow::Locking(_)) {
            // Already locking to close this window.
            return Task::none();
        }
        if self.busy()
            || self.vault.editor.as_ref().is_some_and(|draft| draft.dirty)
            || self.settings.is_dirty()
        {
            self.ui.close = presentation::CloseFlow::ConfirmDiscard(id);
            self.hide_secrets();
            iced::widget::operation::focus("keep-window-open")
        } else {
            self.close_by_policy(id)
        }
    }

    /// Close an unlocked window as the lock-on-close setting says.
    fn close_by_policy(&mut self, id: iced::window::Id) -> Task<Message> {
        if self.connection.session.is_none() {
            return self.close_and_remember(id);
        }
        use pm_service::config::CloseAction;
        match self.conf.desktop.close_action {
            CloseAction::Ask => {
                self.ui.close = presentation::CloseFlow::ChooseLock(id);
                self.hide_secrets();
                iced::widget::operation::focus("lock-and-close")
            }
            CloseAction::Lock => self.close_window(id, true),
            CloseAction::KeepUnlocked => self.close_and_remember(id),
        }
    }

    /// Close the window, remembering its size for the next launch.
    fn close_and_remember(&self, id: iced::window::Id) -> Task<Message> {
        // Resize events are in app units, which the app's own scale enlarges.
        let (width, height) = (
            self.ui.width * self.scale_factor(),
            self.ui.height * self.scale_factor(),
        );
        if let Some(path) = window_size_path()
            && width >= 480.0
            && height >= 480.0
        {
            let size = serde_json::json!({"width": width, "height": height});
            let _ = std::fs::write(path, size.to_string());
        }
        iced::window::close(id)
    }

    /// Close after locking, or right away while keeping the vault unlocked.
    fn close_window(&mut self, id: iced::window::Id, lock: bool) -> Task<Message> {
        if lock && self.connection.running && self.connection.session.is_some() {
            self.ui.close = presentation::CloseFlow::Locking(id);
            self.request(
                Job::Lock { close: Some(id) },
                ServerCommand::Lock(true),
                None,
            )
        } else {
            self.close_and_remember(id)
        }
    }

    /// Apply the reply of the latest request; older completions are ignored.
    fn finish(
        &mut self,
        serial: u64,
        job: Job,
        result: Arc<Result<Reply, Failure>>,
    ) -> Task<Message> {
        if serial != self.serial {
            return Task::none();
        }
        self.request_state = RequestState::Idle;
        // Whatever finished, a lock-to-close is over: it closed the window
        // below, failed, or was replaced by newer work.
        if matches!(self.ui.close, presentation::CloseFlow::Locking(_)) {
            self.ui.close = presentation::CloseFlow::Open;
        }
        let result = Arc::try_unwrap(result).unwrap_or_else(|shared| (*shared).clone());
        let task = match result {
            Ok(reply) => self.complete(job, reply),
            Err(error) => self.fail(job, error),
        };
        let pushed = self.apply_deferred_status();
        Task::batch([task, pushed, self.open_requested_item()])
    }

    /// Apply a request that failed before the server answered it.
    fn fail(&mut self, job: Job, error: Failure) -> Task<Message> {
        if job == Job::Bulk
            && let Some(task) = self.stop_bulk(&error.message)
        {
            return task;
        }
        let at_field = matches!(job, Job::Create | Job::Unlock);
        if at_field {
            self.connection.creation = None;
            // Shown beside the password field as well as in the status bar.
            self.ui.unlock_error = Some(error.message.clone());
        }
        self.report_error(error.message);
        if at_field {
            return iced::widget::operation::focus("master-password");
        }
        if matches!(job, Job::Workflow(_)) {
            self.stop_tool_watches();
        }
        if job == Job::Workflow(workflows::Action::NewVault) {
            self.connection.creation = None;
        }
        if let Some(id) = error.uncertain_operation {
            self.recovery = Recovery::AwaitingOutcome(id);

            self.notice.push_str(
                " The change may have completed. Check its outcome before making \
                 another change.",
            );
            self.vault.editor = Editor::Closed;
            self.hide_secrets();
        }
        if matches!(job, Job::Connect | Job::Attach | Job::Status) {
            self.service_stopped();
            self.clear_vault();
        }
        if job == (Job::DiscoverVaults { then_connect: true }) {
            return self.connect();
        }
        Task::none()
    }

    /// Open an item asked for while another request ran (`pm gui --open`
    /// or the extension), once the vault is unlocked, listed and idle.
    fn open_requested_item(&mut self) -> Task<Message> {
        if self.busy() || self.connection.session.is_none() || self.vault.items_revision.is_none() {
            return Task::none();
        }
        let Some(id) = self.ui.open_after_unlock.take() else {
            return Task::none();
        };
        self.tab = Tab::Vault;
        self.navigate(Navigate::Select(id))
    }

    /// The service is no longer reachable: forget its status feed, so
    /// records still queued from its subscription are ignored.
    fn service_stopped(&mut self) {
        self.connection.running = false;
        self.connection.endpoint += 1;
        self.connection.feed = connection::StatusFeed::Polling;
    }

    /// Apply pushed status the way a status reply is applied. Heartbeats
    /// that repeat the applied status do nothing. A record that arrives
    /// during a user operation is not applied: a lock or another session
    /// clears the vault view at once, and status is requested once the
    /// operation finishes (see [`Self::apply_deferred_status`]).
    fn status_event(&mut self, endpoint: u64, event: backend::StatusEvent) -> Task<Message> {
        if endpoint != self.connection.endpoint || !self.connection.running {
            return Task::none();
        }
        let reply = match event {
            backend::StatusEvent::Ended => {
                self.connection.feed = connection::StatusFeed::Polling;
                return Task::none();
            }
            // The record arrived but could not be completed locally (the
            // vault folder or operation journal was unreadable): ask instead.
            backend::StatusEvent::Refresh => {
                self.connection.feed.subscribe();
                if self.busy() {
                    self.connection.feed.defer();
                    return Task::none();
                }
                if self.polling() {
                    return Task::none();
                }
                return self.status();
            }
            backend::StatusEvent::Record(reply) => reply,
        };
        self.connection.feed.subscribe();
        let record = connection::StatusRecord::of(&reply);
        if record.is_some() && record == self.connection.status_record {
            // Nothing changed since the status on screen.
            self.connection.last_status = Instant::now();
            return Task::none();
        }
        if self.busy() {
            self.invalidate_session(&reply);
            self.connection.feed.defer();
            return Task::none();
        }
        // The pushed record is newer than a status or watch read in flight.
        self.cancel_passive_read();
        self.connection.last_status = Instant::now();
        self.complete(Job::Status, *reply)
    }

    /// Clear the vault view at once when pushed status shows the session on
    /// screen ended, unless the request in flight itself changes the session.
    fn invalidate_session(&mut self, reply: &Reply) {
        let Reply::Server { response, .. } = reply else {
            return;
        };
        let ResponsePayload::Status(status) = &response.payload else {
            return;
        };
        let next = if status.locked {
            None
        } else {
            response.session_id.as_ref()
        };
        let replacing = matches!(
            &self.request_state,
            RequestState::Busy { job, .. } if job.changes_session()
        );
        if self.connection.session.is_some()
            && self.connection.session.as_ref() != next
            && !replacing
        {
            self.clear_vault();
        }
    }

    /// Request status once the operation during which a record was pushed
    /// has finished, unless newer work is running. The held-back record is
    /// not applied: its vault list and operation journal were read when it
    /// arrived, possibly before the operation cleared its journal entry,
    /// which would then reopen a settled change for review. The status
    /// reply (or a newer pushed record) clears the flag.
    fn apply_deferred_status(&mut self) -> Task<Message> {
        if !self.connection.feed.deferred()
            || self.busy()
            || self.polling()
            || !self.connection.running
        {
            return Task::none();
        }
        self.status()
    }

    /// Expire timed values, poll watches, and check server status.
    fn tick(&mut self, now: Instant) -> Task<Message> {
        if self
            .workspace
            .result_until
            .is_some_and(|deadline| now >= deadline)
        {
            self.workspace.result = None;
            self.workspace.result_until = None;
        }
        if self
            .vault
            .reveal_until
            .is_some_and(|deadline| now >= deadline)
        {
            self.hide_secrets();
        }
        if self.generation.value.expire(now) {
            self.generation.stats.clear();
            self.ui.transfer_generated = false;
            if self.notice.kind() == NoticeKind::GeneratedReady {
                self.notice = "Generated secret cleared after 60 seconds. Generate \
                               another when you need it."
                    .into();
            }
        }
        // Allow timer jitter so an idle tick at the poll cadence is not skipped.
        // The status check runs first so a fast watch can never starve it.
        let interval = self.status_interval();
        // Until the status held back during an operation is current again,
        // neither the poll below nor a watch may run.
        if self.connection.feed.deferred() {
            return self.apply_deferred_status();
        }
        if self.connection.running
            && !self.busy()
            && !self.polling()
            && now.duration_since(self.connection.last_status)
                >= interval - Duration::from_millis(250)
        {
            return self.status();
        }
        // Watches need a current session. A live status subscription keeps it
        // current (changes arrive as pushes); otherwise require a recent poll.
        let status_current = match &self.connection.feed {
            connection::StatusFeed::Pushed { deferred } => !deferred,
            connection::StatusFeed::Polling => {
                now.saturating_duration_since(self.connection.last_status) < Duration::from_secs(2)
            }
        };
        if !self.busy() && !self.polling() && status_current {
            return self.poll_tool_watches(now);
        }
        Task::none()
    }

    /// Collapsing a section hides secrets it may have shown.
    fn toggle_disclosure(&mut self, section: presentation::Disclosure) {
        use presentation::Disclosure;
        let expanded = match section {
            Disclosure::Unlock => &mut self.ui.unlock_advanced,
            Disclosure::Editor => &mut self.ui.editor_advanced,
            Disclosure::Authenticators => &mut self.ui.editor_authenticators,
            Disclosure::Generator => &mut self.ui.generator_advanced,
            Disclosure::Shortcuts => &mut self.ui.shortcuts,
            Disclosure::Troubleshooting => &mut self.ui.troubleshooting,
        };
        *expanded = !*expanded;
        if !*expanded {
            if matches!(section, Disclosure::Unlock) {
                self.connection.key_path.zeroize();
            }
            self.hide_secrets();
        }
    }

    /// Move to the vault search, closing a compact detail pane first.
    fn focus_search(&mut self) -> Task<Message> {
        self.tab = Tab::Vault;
        self.hide_secrets();
        if self.compact() && (self.vault.editor.is_some() || self.vault.item.is_some()) {
            return self
                .navigate(Navigate::Close)
                .chain(iced::widget::operation::focus("vault-search"));
        }
        iced::widget::operation::focus("vault-search")
    }

    /// Leave the current screen for a Tools section or file operation.
    fn open_tools(&mut self, event: workflows::Event) -> Task<Message> {
        self.vault.undo_trash = None;
        self.hide_secrets();
        self.cancel_passive_read();
        self.tab = Tab::Tools;
        self.workflow(event)
    }

    /// Open password recovery for one item.
    fn open_item_tools(&mut self, id: usize) -> Task<Message> {
        self.vault.undo_trash = None;
        self.hide_secrets();
        self.cancel_passive_read();
        self.tab = Tab::Tools;
        self.workspace.section = workflows::Section::Recovery;
        self.workspace.selected = self
            .vault
            .items
            .iter()
            .find(|item| item.id == id)
            .map(|item| workflows::Choice {
                id,
                label: item.name.clone(),
            });
        self.workspace.result = None;
        self.workspace.prepared = None;
        workflows::show_form()
    }

    /// Switching tabs hides secrets and cancels reads for the old tab.
    fn switch_tab(&mut self, tab: Tab) -> Task<Message> {
        if tab != self.tab {
            self.vault.undo_trash = None;
        }
        self.hide_secrets();
        self.cancel_passive_read();
        self.workspace.prepared = None;
        self.tab = tab;
        if tab == Tab::Generator && self.generation.value.is_empty() {
            self.preview_generated();
        }
        if tab == Tab::Vault && self.vault.editor.is_none() {
            if let Some(item) = &self.vault.item {
                self.workspace.selected = Some(workflows::Choice {
                    id: item.id,
                    label: item.name.clone(),
                });
            }
            return self.fetch_selected_duo();
        }
        if tab == Tab::Settings {
            if self.ui.settings_section == presentation::SettingsSection::Vault
                && let Some(id) = &self.connection.vault
            {
                self.ui.vault_name = self.names.label(id, &self.connection.vaults);
            }
            return self.launch(Job::OpenSettings, backend::reload_settings);
        }
        Task::none()
    }

    fn complete(&mut self, job: Job, reply: Reply) -> Task<Message> {
        if job != Job::Status {
            self.ui.notice_error = false;
        }
        if let Reply::Bootstrap {
            unlock,
            status,
            list,
        } = reply
        {
            // Applied exactly as the separate replies would be, in order.
            self.connection.prefetched = connection::Prefetched {
                status: Some(*status),
                list: list.map(|list| *list),
            };
            let task = self.complete(job, *unlock);
            self.connection.prefetched = connection::Prefetched::default();
            return task;
        }
        let (reply, saved) = match reply {
            Reply::Created { reply, names } => {
                self.names = names;
                (*reply, None)
            }
            Reply::Saved { reply, saved } => (*reply, Some(saved)),
            reply => (reply, None),
        };
        let Reply::Server {
            response,
            vaults,
            pending,
        } = reply
        else {
            match reply {
                Reply::Settings {
                    conf,
                    restart_required,
                } => {
                    let restart_required = restart_required
                        || self.connection.running && self.conf.restart_required_by(&conf);
                    if !self.connection.running
                        && conf.server.port != self.conf.server.port
                        && self.connection.client.port == self.conf.server.port
                    {
                        self.reset_connection(conf.server.port);
                    }
                    if self.connection.session.is_none()
                        && conf.unlock.vault_id != self.conf.unlock.vault_id
                    {
                        self.connection.vault = conf.unlock.vault_id.clone();
                    }
                    self.settings = SettingsDraft::from(&conf);
                    self.connection.unlock_timeout = conf.unlock.timeout.to_string();
                    self.generation.length = conf.genpass.length.to_string();
                    self.refresh_generator_stats(&conf);
                    self.conf = conf;
                    self.ui.restart_needed |= restart_required;
                    self.notice = if restart_required {
                        "Settings saved. Restart the local service to apply recovery and SSH agent \
                         settings. The lock timeout applies on the next unlock."
                    } else {
                        "Settings saved. The lock timeout applies on the next unlock."
                    }
                    .into();
                }
                Reply::Vaults { vaults, names } => {
                    self.names = names;
                    self.apply_vaults(vaults);
                    if job == (Job::DiscoverVaults { then_connect: true }) {
                        return self.connect();
                    }
                }
                Reply::Configuration(conf) if job == Job::CloudConnect => {
                    self.apply_configuration(conf);
                    self.notice = "Connected to the sync server. Turn on sync for a vault or \
                                   download one."
                        .into();
                }
                Reply::Configuration(conf) => {
                    self.apply_configuration(conf);
                    if job != Job::ReloadSettings
                        && self.notice.kind() == NoticeKind::SettingsReloaded
                    {
                        self.notice.clear();
                    }
                    if let Job::Reload(then) = job {
                        return self.resume(then);
                    }
                }
                Reply::Copied => {
                    let seconds = self.conf.clipboard.timeout;
                    self.notice = if job == Job::UsernameCopied {
                        format!("Username copied. The clipboard clears in {seconds} seconds.")
                            .into()
                    } else {
                        format!("Password copied. The clipboard clears in {seconds} seconds.")
                            .into()
                    };
                }
                Reply::Names(names) => {
                    self.names = names;
                    self.notice = "Vault name saved on this device.".into();
                }
                Reply::WebsiteOpened => {
                    self.notice = "Website opened in your default browser.".into()
                }
                Reply::Acknowledged => {
                    self.recovery = Recovery::Clear;

                    self.notice =
                        "Previous outcome acknowledged. You can make a new change.".into();
                    return self.status();
                }
                Reply::KeyFile(Some(path)) => {
                    self.connection.key_path = path;
                    self.connection.master.zeroize();
                    self.notice.clear();
                }
                Reply::PickedFile(field, Some(path)) => self.workspace.edit(field, path),
                Reply::AttachmentPath(Some(path)) => {
                    if let Job::PickAttachment { id, save } = job {
                        return self.attachment_picked(id, save, path);
                    }
                }
                Reply::Local(message) if job == Job::Local => self.notice = message.into(),
                Reply::Local(message) => self
                    .workspace
                    .receive(ResponsePayload::Message(message), None),
                _ => {}
            }
            return Task::none();
        };
        let response = *response;
        if let Some(notice) = &response.notice {
            self.ui.format_notice = Some(notice.clone());
        }
        if self.recovery.id().is_none() {
            self.recovery = pending
                .first()
                .cloned()
                .map_or(Recovery::Clear, Recovery::AwaitingOutcome);
        }
        // A change that committed but needs review stays open for
        // acknowledgement (desktop policy; see backend::journal_may_forget).
        if let Some(receipt) = &response.operation
            && receipt.state.committed()
            && receipt.state.needs_review()
        {
            self.recovery = Recovery::AwaitingOutcome(receipt.operation_id.clone());
        }
        let incomplete_audit = job == Job::Workflow(workflows::Action::Audit)
            && response.code == ResponseCode::Failure as i32
            && matches!(response.payload, ResponsePayload::Audit(_));
        if incomplete_audit
            && (self.connection.session.is_none() || self.connection.session != response.session_id)
        {
            self.clear_vault();
            self.notice =
                "The vault session changed. Unlock or reopen the vault to continue.".into();
            return self.status();
        }
        let audit_warning = incomplete_audit.then(|| response.error_message());
        if incomplete_audit {
            self.hide_secrets();
        }
        if response.code != ResponseCode::Success as i32 && !incomplete_audit {
            if matches!(
                job,
                Job::Create | Job::Unlock | Job::Workflow(workflows::Action::NewVault)
            ) {
                self.connection.creation = None;
            }
            self.report_error(response.error_message());
            self.hide_secrets();
            // `Busy` (too many key derivations at once) is not a conflict:
            // nothing was checked, so the session, drafts and any pending
            // passkey confirmation stay as they are for a retry.
            if response.code == ResponseCode::Conflict as i32 {
                self.stop_tool_watches();
                self.workspace.prepared = None;
                if self.connection.session.is_some()
                    && self.connection.session == response.session_id
                    && self.vault.editor.is_some()
                    && self.vault.item.is_some()
                {
                    self.vault.editor.require_review();
                    self.notice.push_str(
                        " Your unsaved edits are kept. Review the latest item before reapplying \
                         them.",
                    );
                } else {
                    self.clear_vault();
                    self.notice
                        .push_str(" The session changed. Unlock the vault again.");
                }
            }
            if matches!(job, Job::Connect | Job::Attach | Job::Status) {
                self.service_stopped();
                self.clear_vault();
                return Task::none();
            }
            // A refused bulk step ends the run like a lost one: say how far it got.
            if job == Job::Bulk
                && let Some(task) = self.stop_bulk(&response.error_message())
            {
                return task;
            }
            return self.status();
        }
        if matches!(job, Job::Connect | Job::Attach | Job::Status) {
            // This status is newer than any record pushed while it ran.
            self.connection.feed.settle();
            let record = connection::StatusRecord::new(&response, &vaults, &pending);
            let known: Vec<String> = self
                .ui
                .passkey_requests
                .iter()
                .map(|r| r.id.clone())
                .collect();
            let task = self.complete_status(job, response, vaults);
            self.connection.status_record = record;
            // A new passkey request waits for this window: ask the desktop
            // to draw attention to it without stealing focus.
            if self
                .ui
                .passkey_requests
                .iter()
                .any(|request| !known.contains(&request.id))
            {
                let attention = iced::window::latest().then(|window| match window {
                    Some(id) => iced::window::request_user_attention(
                        id,
                        Some(iced::window::UserAttention::Critical),
                    ),
                    None => Task::none(),
                });
                return Task::batch([task, attention]);
            }
            return task;
        }
        // A lock or another client switching vaults invalidates every selection.
        if !job.changes_session() && self.connection.session != response.session_id {
            self.clear_vault();
            self.notice =
                "The vault session changed. Unlock or reopen the vault to continue.".into();
            return self.status();
        }
        let changed_id = response
            .changes
            .as_ref()
            .and_then(|changes| changes.items.first())
            .map(|item| item.id);
        let incremental = response
            .changes
            .as_ref()
            .is_some_and(|changes| self.apply_item_changes(changes));
        if matches!(job, Job::List | Job::SavedList | Job::RefreshItem(..))
            && matches!(response.payload, ResponsePayload::ItemPage(_))
        {
            // A new list replaces the rest of an older one still loading.
            self.vault.loading = None;
            self.vault.facets = None;
            self.vault.items_revision = response.vault_revision;
            self.vault_revision = response.vault_revision.or(self.vault_revision);
        }
        match (job, response.payload) {
            (
                job @ (Job::CloudList | Job::CloudConflicts | Job::CloudResolve | Job::Cloud),
                payload,
            ) => {
                return self.complete_cloud(job, payload);
            }
            (Job::Workflow(action), payload) => {
                return self.complete_workflow(
                    action,
                    payload,
                    response.session_id,
                    audit_warning,
                    incremental,
                );
            }
            (
                job @ (Job::ConflictReview
                | Job::Copy
                | Job::Delete
                | Job::Field(..)
                | Job::FieldCopy
                | Job::Item
                | Job::List
                | Job::OpenItem(..)
                | Job::RefreshItem(..)
                | Job::Reveal
                | Job::Save
                | Job::SaveEditor
                | Job::SavedList
                | Job::UsernameValue
                | Job::Favorite(..)
                | Job::Attachment(..)
                | Job::Bulk),
                payload,
            ) => {
                return self.complete_item(job, payload, incremental, changed_id, saved);
            }
            (Job::Reconcile, ResponsePayload::Operation(receipt)) => {
                // Desktop policy: every state that needs review, settled or
                // not, waits for the user's acknowledgement.
                if receipt.state.needs_review() {
                    self.recovery = Recovery::AwaitingAcknowledgement(receipt.clone());
                    self.notice = "The previous outcome or storage durability is uncertain. \
                                   Inspect the vault before acknowledging it; the operation \
                                   will not be retried."
                        .into();
                } else if receipt.state.is_settled() {
                    self.recovery = Recovery::Clear;
                    self.notice = if receipt.state.committed() {
                        "The previous change completed. Vault contents have been refreshed."
                    } else {
                        "The previous change failed. Review the vault before trying again."
                    }
                    .into();
                } else {
                    self.notice =
                        "The previous operation is still running. Check again shortly.".into()
                }
                if self.connection.session.is_some() {
                    return self.navigate(Navigate::Refresh);
                }
                return self.status();
            }
            (Job::SshDecision, _) => return self.status(),
            (Job::PasskeyDecision | Job::PasskeyPin, ResponsePayload::Message(message)) => {
                self.notice = message.into();
                return self.status();
            }
            (Job::Stop { restart }, _) => {
                self.clear_vault();
                self.service_stopped();
                self.ui.restart_needed = false;
                if restart {
                    self.notice = "Restarting the local service…".into();
                    return self.connect();
                }
                self.notice = "Server stopped.".into();
            }
            (Job::Lock { close: Some(id) }, _) => {
                self.clear_vault();
                return self.close_and_remember(id);
            }
            (Job::Create | Job::Unlock | Job::Lock { .. }, payload) => {
                self.ui.unlock_error = None;
                let known = if job == Job::Unlock {
                    self.connection
                        .vault
                        .clone()
                        .zip(response.session_id.clone())
                } else {
                    None
                };
                let creation = if job == Job::Create && self.recovery.id().is_none() {
                    self.connection.creation.take()
                } else {
                    None
                };
                self.clear_vault();
                self.vault.active_vault = known;
                self.connection.creating = false;
                self.notice = String::new().into();
                if job == Job::Create {
                    // The server names the file it created.
                    if let ResponsePayload::Vault(reference) = payload {
                        if let Some(creation) = creation {
                            return self.open_created_vault(reference.vault_file, creation);
                        }
                        self.connection.vault = Some(reference.vault_file);
                    }
                    self.notice = "Vault created. Select it and unlock to continue.".into();
                }
                return self.status();
            }
            _ => {
                self.notice =
                    "The server returned an unexpected response. Refresh the vault.".into()
            }
        }
        Task::none()
    }

    /// Name and open exactly the vault the server just created, with the
    /// credentials it was created with, as `pm vaults create` does.
    fn open_created_vault(&mut self, id: String, creation: Creation) -> Task<Message> {
        self.connection.vault = Some(id.clone());
        self.notice = "Opening your new vault…".into();
        let client = self.connection.client.clone();
        let timeout = self.conf.unlock.timeout;
        self.launch(Job::Unlock, move || {
            backend::open_created(&client, id, creation.name, creation.key, timeout)
        })
    }

    /// Iced's update: apply `message`, then tell the tray about the
    /// connection and lock state it may have changed.
    fn update_and_publish(&mut self, message: Message) -> Task<Message> {
        let task = self.update(message);
        #[cfg(target_os = "linux")]
        tray::set_state(self.connection.running, self.connection.session.is_some());
        task
    }

    fn view(&self) -> Element<'_, Message> {
        view::view(self)
    }
}

/// Draft edits invalidate a prepared Tools operation that was reviewed against the old draft.
fn edits_draft(message: &Message) -> bool {
    matches!(
        message,
        Message::Name(_)
            | Message::Username(_)
            | Message::Kind(_)
            | Message::Password(_)
            | Message::ReplacePassword(_)
            | Message::AddField
            | Message::FieldName(..)
            | Message::FieldValue(..)
            | Message::TemplateValue(..)
            | Message::FieldSecret(..)
            | Message::RemoveField(_)
            | Message::MultilineSecret(_)
            | Message::SecretEdit(_)
            | Message::Url(..)
            | Message::Tags(_)
            | Message::Favorite(_)
            | Message::AddUrl
            | Message::RemoveUrl(_)
            | Message::Notes(_)
            | Message::Generate
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod render_tests;

#[cfg(test)]
mod flow_tests;

#[cfg(test)]
mod benchmarks;
