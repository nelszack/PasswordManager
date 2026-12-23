use super::*;

pub(super) struct State {
    pub(super) token: SecretString,
    pub(super) vaults: Vec<String>,
    pub(super) vault: Option<String>,
    pub(super) review: Option<pm_service::cloud::ConflictReview>,
    pub(super) choices: Vec<pm_service::cloud::Choice>,
    /// The sync page asks before deleting recovery copies.
    pub(super) confirm_recovery_cleanup: bool,
}

impl App {
    pub(super) fn update_cloud(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Cloud(action) if !self.busy() => {
                self.cloud.confirm_recovery_cleanup = false;
                let job = if matches!(action, pm_service::cloud::Action::List) {
                    Job::CloudList
                } else if matches!(action, pm_service::cloud::Action::Conflicts) {
                    self.cloud.review = None;
                    self.cloud.choices.clear();
                    Job::CloudConflicts
                } else {
                    self.cloud.review = None;
                    self.cloud.choices.clear();
                    Job::Cloud
                };
                return self.request(job, ServerCommand::Cloud(action), None);
            }
            Message::CloudChoice(id, field, side) => {
                if !self.busy() {
                    self.cloud
                        .choices
                        .retain(|c| c.id != id || c.field != field);
                    self.cloud
                        .choices
                        .push(pm_service::cloud::Choice { id, field, side });
                }
            }
            Message::CloudChooseAll(side) => {
                if !self.busy()
                    && let Some(review) = &self.cloud.review
                {
                    self.cloud.choices = review
                        .items
                        .iter()
                        .flat_map(|item| {
                            item.fields
                                .iter()
                                .map(move |field| pm_service::cloud::Choice {
                                    id: item.id,
                                    field: field.field.clone(),
                                    side,
                                })
                        })
                        .collect();
                }
            }
            Message::ResolveCloud => {
                if !self.writes_allowed() || self.vault.editor.as_ref().is_some_and(|d| d.dirty) {
                    self.notice = "Save or discard pending item edits before resolving sync \
                                   conflicts."
                        .into();
                    return Task::none();
                }
                if let Some(review) = self.cloud.review.take() {
                    let resolution = pm_service::cloud::Resolution {
                        token: review.token,
                        choices: std::mem::take(&mut self.cloud.choices),
                    };
                    self.hide_secrets();
                    self.workspace.clear_vault();
                    return self.request(
                        Job::CloudResolve,
                        ServerCommand::Cloud(pm_service::cloud::Action::Resolve(resolution)),
                        None,
                    );
                }
            }
            Message::ConfirmRecoveryCleanup(ask) => self.cloud.confirm_recovery_cleanup = ask,
            Message::CloudToken(token) => self.cloud.token = token,
            Message::CloudVault(id) => self.cloud.vault = Some(id),
            Message::ConnectCloud if !self.busy() => {
                let token = std::mem::take(&mut self.cloud.token);
                let url = self.settings.sync_server.trim().to_owned();
                return self.launch(Job::CloudConnect, move || {
                    backend::connect_cloud(&url, &token)
                });
            }
            _ => {}
        }
        Task::none()
    }
}

impl App {
    pub(super) fn complete_cloud(&mut self, job: Job, payload: ResponsePayload) -> Task<Message> {
        match (job, payload) {
            (Job::CloudList, ResponsePayload::CloudVaults(vaults)) => {
                self.cloud.vaults = vaults.into_iter().map(|v| v.id).collect();
                self.cloud.vault = self.cloud.vaults.first().cloned();
                self.notice =
                    format!("{} cloud vault(s) available", self.cloud.vaults.len()).into();
            }
            (Job::CloudConflicts, ResponsePayload::CloudConflicts(review)) => {
                self.notice = if review.items.is_empty() {
                    "No item differences. Apply the resolution to reconcile the snapshots."
                } else {
                    "Choose which values to keep, then apply the resolution."
                }
                .into();
                self.cloud.choices.clear();
                self.cloud.review = Some(review);
            }
            (Job::CloudResolve, ResponsePayload::Message(message)) => {
                self.notice = message.into();
                self.workspace.clear_vault();
                self.vault.item = None;
                self.vault.editor = Editor::Closed;
                self.vault.undo_trash = None;
                return self.load_items();
            }
            (Job::Cloud, ResponsePayload::Message(message)) => {
                self.notice = message.into();
                return self.refresh_vaults();
            }

            _ => {
                self.notice =
                    "The server returned an unexpected response. Refresh the vault.".into()
            }
        }
        Task::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_cloud_replies_populate_picker_and_clear_previous_choices() {
        let mut app = super::super::tests::app();
        let _ = app.complete_cloud(
            Job::CloudList,
            ResponsePayload::CloudVaults(vec![pm_service::cloud::RemoteVault {
                id: "a".repeat(32),
                version: "b".repeat(32),
                size: 123,
            }]),
        );
        assert_eq!(app.cloud.vault.as_deref(), Some("a".repeat(32).as_str()));
        app.cloud.choices.push(pm_service::cloud::Choice {
            id: 1,
            field: "name".into(),
            side: pm_service::cloud::Side::Local,
        });
        let _ = app.complete_cloud(
            Job::CloudConflicts,
            ResponsePayload::CloudConflicts(pm_service::cloud::ConflictReview {
                token: "review".into(),
                items: vec![],
            }),
        );
        assert!(app.cloud.choices.is_empty());
        assert_eq!(app.cloud.review.as_ref().unwrap().token, "review");
    }

    #[test]
    fn deleting_recovery_copies_asks_first_and_any_cloud_action_ends_the_question() {
        use pm_service::cloud::Action;
        let mut app = super::super::tests::app();
        let _ = app.update_cloud(Message::ConfirmRecoveryCleanup(true));
        assert!(app.cloud.confirm_recovery_cleanup);
        let _ = app.update_cloud(Message::ConfirmRecoveryCleanup(false));
        assert!(!app.cloud.confirm_recovery_cleanup);
        let _ = app.update_cloud(Message::ConfirmRecoveryCleanup(true));
        let _ = app.update_cloud(Message::Cloud(Action::DeleteRecoveryCopies));
        assert!(!app.cloud.confirm_recovery_cleanup);
    }
}
