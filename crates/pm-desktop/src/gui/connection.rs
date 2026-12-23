use super::*;

pub(super) struct State {
    pub(super) client: AuthenticatedClient,
    pub(super) running: bool,
    pub(super) session: Option<String>,
    pub(super) vaults: Vec<String>,
    pub(super) vault: Option<String>,
    pub(super) master: SecretString,
    pub(super) confirmation: SecretString,
    pub(super) key_path: SecretString,
    pub(super) unlock_timeout: String,
    pub(super) creating: bool,
    pub(super) creation: Option<Creation>,
    /// The last status check: a reply, or a pushed record.
    pub(super) last_status: Instant,
    pub(super) feed: StatusFeed,
    /// Counts endpoints and service restarts; pushed records from an older
    /// subscription carry an older number and are ignored.
    pub(super) endpoint: u64,
    /// The status last applied, so repeated heartbeats are skipped.
    pub(super) status_record: Option<StatusRecord>,
    /// Replies fetched together with an unlock. They exist only while that
    /// unlock's reply is applied, and stand in for the status and list
    /// requests the app would send next.
    pub(super) prefetched: Prefetched,
}

#[derive(Default)]
pub(super) struct Prefetched {
    pub(super) status: Option<Reply>,
    pub(super) list: Option<Reply>,
}

/// How server status reaches the window.
pub(super) enum StatusFeed {
    /// No push subscription: poll every `STATUS_INTERVAL`.
    Polling,
    /// The server pushes each change and a heartbeat; polling is only a
    /// rare safety check. `deferred` is set when a record arrived during a
    /// user operation: status is requested once it finishes. The record
    /// itself is not kept, because the vault list and operation journal
    /// attached to it may predate the operation's own outcome.
    Pushed { deferred: bool },
}

impl StatusFeed {
    pub(super) fn subscribed(&self) -> bool {
        matches!(self, Self::Pushed { .. })
    }
    pub(super) fn deferred(&self) -> bool {
        matches!(self, Self::Pushed { deferred: true })
    }
    pub(super) fn subscribe(&mut self) {
        if !self.subscribed() {
            *self = Self::Pushed { deferred: false };
        }
    }
    pub(super) fn defer(&mut self) {
        *self = Self::Pushed { deferred: true };
    }
    /// Status is current again: forget a record held back during an operation.
    pub(super) fn settle(&mut self) {
        if let Self::Pushed { deferred } = self {
            *deferred = false;
        }
    }
}

/// What a status reply shows, compared to skip records that repeat it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct StatusRecord {
    status: pm_service::protocol::ServerStatus,
    session: Option<String>,
    notice: Option<String>,
    vaults: Vec<String>,
    pending: Vec<String>,
}

impl StatusRecord {
    pub(super) fn new(
        response: &pm_service::protocol::ProtocolResponse,
        vaults: &[String],
        pending: &[String],
    ) -> Option<Self> {
        let ResponsePayload::Status(status) = &response.payload else {
            return None;
        };
        (response.code == ResponseCode::Success as i32).then(|| Self {
            status: status.clone(),
            session: response.session_id.clone(),
            notice: response.notice.clone(),
            vaults: vaults.to_vec(),
            pending: pending.to_vec(),
        })
    }
    pub(super) fn of(reply: &Reply) -> Option<Self> {
        match reply {
            Reply::Server {
                response,
                vaults,
                pending,
            } => Self::new(response, vaults, pending),
            _ => None,
        }
    }
}

impl App {
    pub(super) fn refresh_vaults(&mut self) -> Task<Message> {
        self.launch(
            Job::DiscoverVaults {
                then_connect: false,
            },
            backend::discover_vaults,
        )
    }

    pub(super) fn reload_settings(&mut self) -> Task<Message> {
        self.launch(Job::ReloadSettings, backend::reload_settings)
    }

    pub(super) fn apply_vaults(&mut self, vaults: Vec<String>) {
        self.connection.vaults = vaults;
        // Discovery must not disturb an active session or a valid selection.
        if self.connection.session.is_none()
            && self
                .connection
                .vault
                .as_ref()
                .is_none_or(|selected| !self.connection.vaults.contains(selected))
        {
            self.connection.vault = self
                .conf
                .unlock
                .vault_id
                .as_ref()
                .filter(|default| self.connection.vaults.contains(default))
                .cloned()
                .or_else(|| self.connection.vaults.first().cloned());
        }
    }

    pub(super) fn apply_configuration(&mut self, conf: Config) {
        let restart_required = self.connection.running && self.conf.restart_required_by(&conf);
        self.settings.reload(&conf);

        // Adopt operation defaults without replacing an in-progress unlock or
        // generator choice. Other operations read self.conf when dispatched.
        if self.connection.session.is_none()
            && self.connection.master.is_empty()
            && self.connection.confirmation.is_empty()
            && self.connection.key_path.is_empty()
        {
            if self.connection.unlock_timeout == self.conf.unlock.timeout.to_string() {
                self.connection.unlock_timeout = conf.unlock.timeout.to_string();
            }
            if self.connection.vault == self.conf.unlock.vault_id {
                self.connection.vault = conf.unlock.vault_id.clone();
            }
        }
        if self.generation.length == self.conf.genpass.length.to_string() {
            self.generation.length = conf.genpass.length.to_string();
        }
        self.refresh_generator_stats(&conf);
        self.conf = conf;
        self.confirm_reset_settings = false;
        self.ui.restart_needed |= restart_required;
        self.notice = if restart_required {
            "Settings reloaded. Restart the server to apply recovery and SSH agent settings.".into()
        } else {
            Notice::tagged(NoticeKind::SettingsReloaded, "Settings reloaded.")
        };
    }
}

impl App {
    pub(super) fn update_connection(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Connect => return self.connect(),
            Message::RefreshVaults => return self.refresh_vaults(),
            Message::ReloadSettings => return self.reload_settings(),
            Message::Vault(vault) => {
                self.ui.vault_name = self.names.label(&vault, &self.connection.vaults);
                self.connection.master.zeroize();
                self.connection.key_path.zeroize();
                self.connection.vault = Some(vault);
            }
            Message::Master(password) => {
                self.ui.unlock_error = None;
                // Validation and the meter share one strength estimate per keystroke.
                let score = std::cell::OnceCell::new();
                let scored =
                    || *score.get_or_init(|| zxcvbn::zxcvbn(password.expose(), &[]).score());
                self.ui.master_error = if self.connection.creating {
                    pm_service::encryption::check_new_password(password.expose(), scored).err()
                } else {
                    None
                };
                self.ui.master_strength = (self.connection.creating && !password.is_empty())
                    .then(|| pm_service::password::rating(scored()));
                if self.ui.suggested_master.as_ref() != Some(&password) {
                    self.ui.suggested_master = None;
                }
                self.connection.master = password;
            }
            Message::SuggestMaster if self.connection.creating => {
                if let Ok(phrase) = pm_service::password::generate_passphrase(
                    pm_service::password::DEFAULT_WORDS,
                    pm_service::password::DEFAULT_SEPARATOR,
                ) {
                    let phrase = SecretString::from(phrase);
                    self.connection.confirmation = phrase.clone();
                    self.ui.suggested_master = Some(phrase.clone());
                    return self.update(Message::Master(phrase));
                }
            }
            Message::ConfirmMaster(password) => self.connection.confirmation = password,
            Message::KeyPath(path) => self.connection.key_path = path,
            Message::UnlockTimeout(value) => self.connection.unlock_timeout = value,
            Message::BrowseKey
                if !self.connection.creating && self.connection.session.is_none() =>
            {
                let serial = self.begin_local(Job::PickKey);
                return file_picker::pick_key_file(serial);
            }
            Message::Creating(creating) => {
                self.connection.creating = creating;
                self.ui.master_error = None;
                if creating {
                    self.ui.vault_name = if self.connection.vaults.is_empty() {
                        "Personal vault".into()
                    } else {
                        format!("Vault {}", self.connection.vaults.len() + 1)
                    };
                }
                self.connection.master.zeroize();
                self.connection.confirmation.zeroize();
                self.ui.suggested_master = None;
                self.ui.master_strength = None;
                self.connection.key_path.zeroize();
                self.notice.clear();
                self.ui.notice_error = false;
                return iced::widget::operation::focus("master-password");
            }
            Message::PasskeySecret(value) => self.vault.passkey_secret = value,
            Message::PasskeyDecision(id, confirm) if self.connection.running => {
                let secret = std::mem::take(&mut self.vault.passkey_secret);
                if confirm && secret.expose().is_empty() {
                    self.report_error("Enter your master password or passkey PIN to confirm.");
                    return Task::none();
                }
                return self.request(
                    Job::PasskeyDecision,
                    ServerCommand::PasskeyDecision {
                        id,
                        secret: confirm.then_some(secret),
                    },
                    None,
                );
            }
            Message::PinNew(value) => self.vault.pin_new = value,
            Message::PinConfirm(value) => self.vault.pin_confirm = value,
            Message::SavePasskeyPin(set) if self.connection.session.is_some() => {
                let pin = std::mem::take(&mut self.vault.pin_new);
                let confirm = std::mem::take(&mut self.vault.pin_confirm);
                if set && pin.expose() != confirm.expose() {
                    self.report_error("The passkey PINs do not match.");
                    return Task::none();
                }
                return self.request(
                    Job::PasskeyPin,
                    ServerCommand::SetPasskeyPin(set.then_some(pin)),
                    None,
                );
            }
            Message::SshDecision(id, allow) if self.connection.running => {
                return self.request(
                    Job::SshDecision,
                    ServerCommand::SshDecision { id, allow },
                    None,
                );
            }
            Message::Unlock => {
                let timeout =
                    match pm_service::config::parse_duration(&self.connection.unlock_timeout) {
                        Ok(timeout) => timeout,
                        Err(error) => {
                            self.report_error(format!("Lock timeout: {error}"));
                            return Task::none();
                        }
                    };
                let key = if !self.connection.key_path.is_empty() {
                    let path = match workflows::absolute(self.connection.key_path.expose()) {
                        Ok(path) => path,
                        Err(error) => {
                            self.report_error(error);
                            return Task::none();
                        }
                    };
                    PasswordType::Key(path)
                } else {
                    PasswordType::Password(
                        std::mem::take(&mut self.connection.master).expose_owned(),
                    )
                };
                self.connection.master.zeroize();
                self.connection.key_path.zeroize();
                let envelope = self.envelope(
                    Job::Unlock,
                    ServerCommand::Unlock(UnlockInfo {
                        key,
                        timeout,
                        vault_file: self.connection.vault.clone(),
                    }),
                    None,
                );
                let list = RequestEnvelope::new(super::items::first_page_command());
                let bind = Job::List.session_scoped();
                let client = self.connection.client.clone();
                return self.launch(Job::Unlock, move || {
                    backend::unlock(&client, envelope, list, bind)
                });
            }
            Message::Create if self.writes_allowed() => {
                if let Err(error) = vault_names::validate_name(&self.ui.vault_name) {
                    self.report_error(error);
                    return Task::none();
                }
                if let Err(error) =
                    pm_service::encryption::validate_new_password(self.connection.master.expose())
                {
                    self.report_error(error);
                    return Task::none();
                }
                if self.connection.master != self.connection.confirmation {
                    self.report_error("The two master passwords do not match.");
                    return Task::none();
                }
                // The server applies the same password policy as the CLI.
                let key = PasswordType::Password(
                    std::mem::take(&mut self.connection.master).expose_owned(),
                );
                self.connection.creation = Some(Creation {
                    key: PasswordType::Password(
                        std::mem::take(&mut self.connection.confirmation).expose_owned(),
                    ),
                    name: self.ui.vault_name.trim().to_owned(),
                });
                return self.request(Job::Create, ServerCommand::New(key), None);
            }
            message @ (Message::Restart | Message::Stop) if self.recovery.id().is_none() => {
                self.ui.confirm_stop = false;
                self.clear_vault();
                let restart = matches!(message, Message::Restart);
                return self.request(Job::Stop { restart }, ServerCommand::Kill, None);
            }
            _ => {}
        }
        Task::none()
    }
}

impl App {
    pub(super) fn complete_status(
        &mut self,
        job: Job,
        response: pm_service::protocol::ProtocolResponse,
        vaults: Vec<String>,
    ) -> Task<Message> {
        if let ResponsePayload::Status(status) = response.payload {
            if matches!(job, Job::Connect) {
                self.notice.clear();
            }
            self.connection.running = true;
            self.warning = match (status.warning, status.cloud_warning) {
                (Some(a), Some(b)) => Some(format!("{a}; {b}")),
                (a, b) => a.or(b),
            };
            let revision_changed =
                self.vault_revision.is_some() && self.vault_revision != status.vault_revision;
            self.vault_revision = status.vault_revision;
            let next_session = if status.locked {
                None
            } else {
                response.session_id
            };
            let changed = self.connection.session != next_session;
            if changed {
                let known = self
                    .vault
                    .active_vault
                    .take()
                    .filter(|(_, session)| next_session.as_ref() == Some(session));
                self.clear_vault();
                self.vault.active_vault = known;
            }
            self.ui.ssh_requests = status.ssh_requests;
            if status.passkey_requests.is_empty() {
                self.vault.passkey_secret = SecretString::default();
            }
            self.ui.passkey_requests = status.passkey_requests;
            self.ui.passkey_pin = status.passkey_pin;
            self.connection.session = next_session;
            if status.locked {
                self.connection.vaults = vaults;
                if self
                    .connection
                    .vault
                    .as_ref()
                    .is_none_or(|selected| !self.connection.vaults.contains(selected))
                {
                    self.connection.vault = self.connection.vaults.first().cloned();
                }
                if matches!(job, Job::Connect) {
                    self.notice.clear();
                }
            } else {
                self.connection.vaults = vaults;
                if changed {
                    self.connection.creating = false;
                    return self.load_items();
                }
                if revision_changed {
                    if self.vault.editor.is_some() || self.recovery.id().is_some() {
                        self.notice = "The vault changed on another client or device. Your draft \
                                       is preserved; reopen the item before saving if it changed."
                            .into();
                    } else {
                        self.notice = "Vault updated from another client or device.".into();
                        if let Some(id) = self.vault.item.as_ref().map(|item| item.id) {
                            return self.refresh_item(id, ItemIntent::View, false);
                        }
                        return self.load_items();
                    }
                }
            }
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::tests::app;

    #[test]
    fn discovery_preserves_selection_and_uses_configured_default_when_needed() {
        let mut app = app();
        app.conf.unlock.vault_id = Some("z.enc".into());
        app.apply_vaults(vec!["a.enc".into(), "z.enc".into()]);
        assert_eq!(app.connection.vault.as_deref(), Some("z.enc"));
        app.connection.vault = Some("a.enc".into());
        app.apply_vaults(vec!["a.enc".into(), "z.enc".into()]);
        assert_eq!(app.connection.vault.as_deref(), Some("a.enc"));
        app.connection.session = Some("session".into());
        app.apply_vaults(vec!["z.enc".into()]);
        assert_eq!(app.connection.vault.as_deref(), Some("a.enc"));
        assert_eq!(app.connection.session.as_deref(), Some("session"));
    }

    #[test]
    fn reload_updates_defaults_but_preserves_settings_and_active_operation_inputs() {
        let mut app = app();
        app.settings
            .edit(SettingsField::Length, "invalid draft".into());
        app.connection.unlock_timeout = "7m".into();
        app.generation.length = "35".into();
        app.connection.vault = Some("selected.enc".into());
        let mut external = app.conf.clone();
        external.genpass.length = 42;
        external.copy.passwords = false;
        external.unlock.timeout = 300;
        external.unlock.vault_id = Some("external.enc".into());
        app.apply_configuration(external.clone());
        assert_eq!(app.conf, external);
        assert_eq!(app.settings.length, "invalid draft");
        assert!(!app.settings.password_copy);
        assert_eq!(app.connection.unlock_timeout, "7m");
        assert_eq!(app.generation.length, "35");
        assert_eq!(app.connection.vault.as_deref(), Some("selected.enc"));
    }

    #[test]
    fn reload_updates_untouched_defaults_without_changing_an_active_unlock() {
        let mut app = app();
        let mut external = app.conf.clone();
        external.genpass.length = 42;
        external.unlock.timeout = 300;
        external.unlock.vault_id = Some("external.enc".into());
        app.apply_configuration(external);
        assert_eq!(app.generation.length, "42");
        assert_eq!(app.connection.unlock_timeout, "300");
        assert_eq!(app.connection.vault.as_deref(), Some("external.enc"));

        app.connection.master = "typing".into();
        let mut external = app.conf.clone();
        external.unlock.timeout = 600;
        external.unlock.vault_id = Some("next.enc".into());
        app.apply_configuration(external);
        assert_eq!(app.connection.unlock_timeout, "300");
        assert_eq!(app.connection.vault.as_deref(), Some("external.enc"));
        assert_eq!(app.connection.master.expose(), "typing");
    }
}
