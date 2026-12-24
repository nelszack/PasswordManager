//! The vault tab: browsing, opening, revealing, copying, and deleting items.
//! Editing lives in `editor.rs`; this module owns item selection and replies.
use super::*;

impl App {
    pub(super) fn update_items(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::FilterKind(kind) => {
                self.vault.kind = kind;
                self.vault.item_page = 0;
            }
            Message::FilterTag(tag) => {
                self.vault.tag = tag;
                self.vault.item_page = 0;
            }
            Message::FilterFavorites(value) => {
                self.vault.favorites_only = value;
                self.vault.item_page = 0;
            }
            Message::ToggleSelecting => {
                self.vault.selection = match self.vault.selection {
                    Some(_) => None,
                    None => Some(Selection::default()),
                };
            }
            Message::SelectItem(id) => {
                if let Some(selection) = self.vault.selection.as_mut() {
                    if !selection.ids.remove(&id) {
                        selection.ids.insert(id);
                    }
                    if selection.confirming_trash() {
                        selection.phase = SelectionPhase::Choosing;
                    }
                }
            }
            Message::SelectAllShown if self.vault.selection.is_some() => {
                // The same rows the list shows, in the same order.
                let shown: Vec<usize> = {
                    let matching = self.matching_items();
                    let count = matching.len();
                    let window = presentation::Page::items(self.vault.item_page, count);
                    window
                        .range
                        .map(|offset| {
                            let index = self.ui.sort.index(offset, count);
                            self.vault.items[matching[index]].id
                        })
                        .collect()
                };
                if let Some(selection) = self.vault.selection.as_mut() {
                    selection.ids.extend(shown);
                }
            }
            Message::BulkTag(tag) => {
                if let Some(selection) = self.vault.selection.as_mut() {
                    selection.tag = tag;
                }
            }
            Message::BulkStart(op)
                if self.writes_allowed()
                    && self
                        .vault
                        .selection
                        .as_ref()
                        .is_some_and(|selection| !selection.ids.is_empty()) =>
            {
                if let Some(selection) = self.vault.selection.as_mut()
                    && op == BulkOp::Trash
                    && !selection.confirming_trash()
                {
                    selection.phase = SelectionPhase::ConfirmTrash;
                    return iced::widget::operation::focus("bulk-confirm");
                }
                return self.start_bulk(op);
            }
            Message::BulkConfirm
                if self
                    .vault
                    .selection
                    .as_ref()
                    .is_some_and(Selection::confirming_trash) =>
            {
                return self.start_bulk(BulkOp::Trash);
            }
            Message::BulkCancel => {
                if let Some(selection) = self.vault.selection.as_mut()
                    && selection.confirming_trash()
                {
                    selection.phase = SelectionPhase::Choosing;
                }
            }
            Message::ClearFilters => {
                self.vault.query.clear();
                self.vault.kind = None;
                self.vault.tag = None;
                self.vault.favorites_only = false;
                self.vault.item_page = 0;
            }
            Message::SelectAdjacent(next)
                if self.tab == Tab::Vault
                    && self.vault.editor.is_none()
                    && self.connection.session.is_some() =>
            {
                if let Some(id) = self.adjacent_item(next) {
                    return self.navigate(Navigate::Select(id));
                }
            }
            Message::AddAttachment if self.writes_allowed() && self.vault.editor.is_none() => {
                if let Some(item) = &self.vault.item {
                    let id = item.id;
                    let serial = self.begin_local(Job::PickAttachment { id, save: None });
                    return file_picker::pick_attachment(serial, id, None);
                }
            }
            Message::SaveAttachment(index) if self.vault.editor.is_none() => {
                if let Some(item) = &self.vault.item
                    && let Some(attachment) = item.attachments.get(index)
                {
                    let (id, name) = (item.id, attachment.name.clone());
                    let serial = self.begin_local(Job::PickAttachment {
                        id,
                        save: Some(index),
                    });
                    return file_picker::pick_attachment(serial, id, Some((index, name)));
                }
            }
            Message::RemoveAttachment(index) if self.writes_allowed() => {
                self.vault.remove_attachment = self.vault.item.as_ref().and_then(|item| {
                    item.attachments.get(index).map(|a| AttachmentRemoval {
                        id: item.id,
                        revision: item.revision,
                        name: a.name.clone(),
                    })
                });
            }
            Message::CancelRemoveAttachment => self.vault.remove_attachment = None,
            Message::ConfirmRemoveAttachment if self.writes_allowed() => {
                if let (Some(removal), Some(item)) =
                    (self.vault.remove_attachment.take(), &self.vault.item)
                    && removal.shown_on(item, &removal.name)
                {
                    let AttachmentRemoval { id, revision, name } = removal;
                    return self.request(
                        Job::Attachment(id),
                        ServerCommand::Attachment(AttachmentCommand::Remove {
                            target: Target::Id(id),
                            name,
                        }),
                        Some(revision),
                    );
                }
            }
            Message::ToggleFavorite if self.writes_allowed() && self.vault.editor.is_none() => {
                if let Some(item) = &self.vault.item {
                    let mut change = TypedUpdate::from(EntryUpdate {
                        target: Target::Id(item.id),
                        update: EntryChanges::default(),
                        password: None,
                    });
                    change.favorite = Some(!item.favorite);
                    let (id, revision) = (item.id, item.revision);
                    return self.request(
                        Job::Favorite(id),
                        ServerCommand::Update(change),
                        Some(revision),
                    );
                }
            }
            Message::ItemPage(page) => {
                self.vault.item_page = page;
            }
            Message::SortItems(sort) => self.sort_items(sort),

            Message::Search(query) => {
                self.vault.query = query;
                self.vault.item_page = 0;
            }
            Message::Navigate(destination) if self.connection.session.is_some() => {
                if matches!(destination, Navigate::New) && !self.writes_allowed() {
                    return Task::none();
                }
                self.tab = Tab::Vault;
                return self.navigate(destination);
            }
            Message::UndoDelete if self.writes_allowed() && self.vault.editor.is_none() => {
                if let Some((id, session)) = self.vault.undo_trash.take()
                    && self.connection.session.as_ref() == Some(&session)
                {
                    return self.request(
                        Job::Workflow(workflows::Action::RestoreTrash(id)),
                        ServerCommand::RestoreTrash(id),
                        None,
                    );
                }
            }
            Message::CopyUsername
                if self.writes_allowed()
                    && self.connection.session.is_some()
                    && self.vault.editor.is_none() =>
            {
                return self.reload_then(Then::FetchUsername);
            }
            Message::OpenWebsite(index)
                if self.connection.session.is_some() && self.vault.editor.is_none() =>
            {
                if let Some(url) = self
                    .vault
                    .item
                    .as_ref()
                    .and_then(|item| item.urls.get(index))
                    .cloned()
                {
                    return self.launch(Job::OpenWebsite, move || {
                        website::open(&url).map_err(Failure::from)?;
                        Ok(Reply::WebsiteOpened)
                    });
                }
            }
            Message::RevealField(target) => match self.custom_field_command(target, false) {
                Ok((command, revision)) => {
                    self.hide_secrets();
                    return self.request(Job::Field(target), command, Some(revision));
                }
                Err(error) => self.report_error(error),
            },
            Message::HideField(target) => {
                if let Some(field) = self
                    .vault
                    .item
                    .as_mut()
                    .filter(|item| item.id == target.id && item.revision == target.revision)
                    .and_then(|item| item.fields.get_mut(target.index))
                    && field.secret
                {
                    field.value = None;
                }
                if self.vault.item.as_ref().is_some_and(|item| {
                    item.password.is_none()
                        && item
                            .fields
                            .iter()
                            .all(|field| !field.secret || field.value.is_none())
                }) {
                    self.vault.reveal_until = None;
                }
            }
            Message::CopyField(target) if self.writes_allowed() => {
                return self.reload_then(Then::CopyField(target));
            }
            Message::Reveal => {
                if self.vault.reveal_until.is_some() {
                    self.hide_secrets();
                } else if let Some(item) = &self.vault.item {
                    return self.request(
                        Job::Reveal,
                        ServerCommand::ManagementItem {
                            id: item.id,
                            reveal: true,
                        },
                        Some(item.revision),
                    );
                }
            }
            Message::Copy if self.writes_allowed() => {
                return self.reload_then(Then::CopyItem);
            }
            Message::Delete => {
                self.vault.delete_confirm = true;
                return Task::batch([
                    iced::widget::operation::snap_to(
                        "account-details",
                        iced::widget::operation::RelativeOffset::START,
                    ),
                    iced::widget::operation::focus("cancel-delete"),
                ]);
            }
            Message::CancelDelete => self.vault.delete_confirm = false,
            Message::ConfirmDelete if self.writes_allowed() => {
                if let Some(item) = &self.vault.item {
                    return self.request(
                        Job::Delete,
                        ServerCommand::Delete(Target::Id(item.id)),
                        Some(item.revision),
                    );
                }
            }
            Message::ReviewConflict if self.vault.editor.conflicted() => {
                if let Some(id) = self.vault.editor.as_ref().and_then(|draft| draft.id) {
                    return self.request(
                        Job::ConflictReview,
                        ServerCommand::ManagementItem { id, reveal: false },
                        None,
                    );
                }
            }
            Message::ReapplyConflict if self.vault.editor.conflicted() => {
                if let Some(original) = &self.vault.item
                    && let Some(latest) = self.vault.editor.reapply(original)
                {
                    self.vault.item = Some(latest);
                    self.notice = "Your edits are reapplied to the reviewed version. Review the \
                                   draft, then Save item."
                        .into();
                    self.ui.notice_error = false;
                }
            }
            _ => {}
        }
        Task::none()
    }

    /// Applies a server reply to an item request.
    pub(super) fn complete_item(
        &mut self,
        job: Job,
        payload: ResponsePayload,
        incremental: bool,
        changed_id: Option<usize>,
        saved: Option<presentation::SavedItem>,
    ) -> Task<Message> {
        match (job, payload) {
            (Job::UsernameValue, ResponsePayload::Item(item)) => {
                if self.vault.item.as_ref().is_some_and(|current| {
                    current.id == item.id && current.revision == item.revision
                }) && let Some(username) = item.username.filter(|value| !value.is_empty())
                {
                    let timeout = self.conf.clipboard.timeout;
                    let username = SecretString::from(username);
                    return self.launch(Job::UsernameCopied, move || {
                        pm_service::clipboard::copy_with_timeout(username.expose(), timeout)
                            .map_err(Failure::from)?;
                        Ok(Reply::Copied)
                    });
                }
            }
            (Job::ConflictReview, ResponsePayload::Item(mut item)) => {
                if self.vault.editor.as_ref().and_then(|draft| draft.id) == Some(item.id) {
                    item.password = None;
                    for field in &mut item.fields {
                        if field.secret {
                            field.value = None;
                        }
                    }
                    self.vault.editor.review(item);
                }
            }
            (Job::List, ResponsePayload::ItemPage(page)) => {
                // The first page arrives with the vault's tags; the whole list
                // follows without blocking the window.
                self.vault.loading =
                    (page.items.len() < page.total).then(|| presentation::ListLoading {
                        total: page.total,
                        generation: presentation::next_epoch(),
                    });
                self.vault.facets = self
                    .vault
                    .loading
                    .as_ref()
                    .and(page.facets)
                    .map(|facets| facets.tags);
                self.replace_items(page.items);
                // An item asked for while locked (`pm gui --open`, or the extension's
                // "Open in desktop app") opens once the unlocked list arrives.
                if let Some(id) = self.ui.open_after_unlock.take() {
                    // A later page may hold it; the server answers for the whole vault.
                    if self.vault.loading.is_some()
                        || self.vault.items.iter().any(|item| item.id == id)
                    {
                        return self
                            .navigate(Navigate::Select(id))
                            .chain(self.load_rest_of_list());
                    }
                    self.notice = "That item is not in this vault.".into();
                }
                return self.load_rest_of_list();
            }
            (Job::SavedList, ResponsePayload::ItemPage(page)) => {
                let selected = saved.and_then(|saved| {
                    let mut matches = page.items.iter().filter(|item| {
                        !saved.previous_ids.contains(&item.id)
                            && item.name == saved.name
                            && item.kind == saved.kind
                    });
                    let id = matches.next()?.id;
                    matches.next().is_none().then_some(id)
                });
                self.replace_items(page.items);
                if let Some(id) = selected {
                    let item = self.vault.items.iter().find(|item| item.id == id).unwrap();
                    return self.open_item(id, ItemIntent::View, Some(item.revision));
                }
                self.notice = "Item saved. Select it from your items to continue.".into();
            }
            (Job::RefreshItem(id, intent), ResponsePayload::ItemPage(page)) => {
                self.replace_items(page.items);
                if let Some(item) = self.vault.items.iter().find(|item| item.id == id) {
                    return self.open_item(id, intent, Some(item.revision));
                }
                self.workspace.hide_secrets();
                self.notice = "This item is no longer available. Refresh the vault.".into();
            }
            (Job::OpenItem(id, ItemIntent::Edit), ResponsePayload::Item(item)) if item.id == id => {
                self.vault.editor = Editor::new(Draft::from_item(&item));
                self.vault.item = Some(item);
                return iced::widget::operation::snap_to_end("credential-editor");
            }
            (Job::Item | Job::OpenItem(_, ItemIntent::View), ResponsePayload::Item(item)) => {
                if let Job::OpenItem(id, ItemIntent::View) = job
                    && item.id != id
                {
                    self.workspace.hide_secrets();
                    self.notice =
                        "The server returned a different account. Refresh the vault.".into();
                    return Task::none();
                }
                self.workspace.selected = Some(workflows::Choice {
                    id: item.id,
                    label: item.name.clone(),
                });
                // Time-based codes show live, with a countdown, as soon as the item opens.
                let live_code = item.otp_mode == Some(pm_service::types::OtpMode::Totp)
                    && !item.has_duo
                    && self.writes_allowed()
                    && self.workspace.watch.otp_target().is_none();
                self.vault.item = Some(item);
                if live_code {
                    return self.update(Message::Workflow(workflows::Event::Toggle(
                        workflows::Toggle::WatchOtp,
                        true,
                    )));
                }
                return self.fetch_selected_duo();
            }
            (Job::Field(target), ResponsePayload::Secret(value)) => {
                if let Some(field) = self
                    .vault
                    .item
                    .as_mut()
                    .filter(|item| item.id == target.id && item.revision == target.revision)
                    .and_then(|item| item.fields.get_mut(target.index))
                    && field.secret
                {
                    field.value = Some(value);
                    self.vault.reveal_until = Some(Instant::now() + Duration::from_secs(15));
                    self.notice.clear();
                }
            }
            (Job::FieldCopy, ResponsePayload::Message(message)) => self.notice = message.into(),
            (Job::Reveal, ResponsePayload::Item(item)) => {
                self.vault.item = Some(item);
                self.vault.reveal_until = Some(Instant::now() + Duration::from_secs(15));
            }
            (Job::Attachment(id), ResponsePayload::Message(message)) => {
                self.notice = message.into();
                return self.refresh_item(id, ItemIntent::View, incremental);
            }
            (Job::Attachment(id), _) => {
                return self.refresh_item(id, ItemIntent::View, incremental);
            }
            (Job::Favorite(id), _) => {
                return self.refresh_item(id, ItemIntent::View, incremental);
            }
            (Job::Bulk, _) => {
                if let Some(bulk) = self.vault.selection.as_mut().and_then(Selection::bulk_mut) {
                    bulk.reload |= !incremental;
                }
                return self.next_bulk();
            }
            (Job::SaveEditor, _) => {
                if let Some(id) = self.vault.editor.as_ref().and_then(|draft| draft.id) {
                    self.notice = "Item saved. You can configure its authenticators below.".into();
                    return self.refresh_item(id, ItemIntent::Edit, incremental);
                }
            }
            (Job::Save, _) => {
                self.ui.editor_show_secret = false;
                let id = self.vault.editor.as_ref().and_then(|draft| draft.id);
                let saved = self
                    .vault
                    .editor
                    .as_ref()
                    .filter(|_| id.is_none())
                    .map(|draft| presentation::SavedItem {
                        name: draft.name.clone(),
                        kind: draft.kind,
                        previous_ids: self.vault.items.iter().map(|item| item.id).collect(),
                    });
                self.workspace.prepared = None;
                self.workspace.clear_inputs();
                self.vault.close_item();
                self.notice = "Item saved.".into();
                if let Some(id) = id.or(incremental.then_some(changed_id).flatten()) {
                    return self.refresh_item(id, ItemIntent::View, incremental);
                }
                return self.load_saved_list(saved);
            }
            (Job::Delete, _) => {
                if let (Some(item), Some(session)) = (&self.vault.item, &self.connection.session) {
                    self.vault.undo_trash = Some((item.id, session.clone()));
                }
                self.workspace.prepared = None;
                self.workspace.clear_inputs();
                self.vault.close_item();
                self.notice = "Item moved to encrypted trash. You can restore it from Tools → \
                               Deleted items."
                    .into();
                return if incremental {
                    Task::none()
                } else {
                    self.load_items()
                };
            }
            (Job::Copy, _) => {
                let label = self.vault.item.as_ref().map_or_else(
                    || "Password".to_owned(),
                    |item| model::secret_label(item.kind),
                );
                self.notice = format!(
                    "{label} copied. The clipboard clears in {} seconds.",
                    self.conf.clipboard.timeout
                )
                .into();
            }
            _ => {
                self.notice =
                    "The server returned an unexpected response. Refresh the vault.".into()
            }
        }
        Task::none()
    }

    /// The item after (or before) the selection in list order, moving the page
    /// along; the first or last item when nothing is selected.
    pub(super) fn adjacent_item(&mut self, next: bool) -> Option<usize> {
        let (position, id) = {
            let matching = self.matching_items();
            let len = matching.len();
            // Converts between a list position and an index into `matching`, both ways.
            let flip = |position: usize| self.ui.sort.index(position, len);
            let current = self.vault.item.as_ref().and_then(|item| {
                matching
                    .iter()
                    .position(|&index| self.vault.items[index].id == item.id)
                    .map(flip)
            });
            let position = match (current, next) {
                (Some(position), true) => (position + 1).min(len.checked_sub(1)?),
                (Some(position), false) => position.saturating_sub(1),
                (None, true) => 0,
                (None, false) => len.checked_sub(1)?,
            };
            if current == Some(position) {
                return None;
            }
            let id = (position < len).then(|| self.vault.items[matching[flip(position)]].id);
            (position, id)
        };
        self.vault.item_page = position / presentation::ITEM_PAGE_SIZE;
        id
    }

    /// Queue the selected items for one bulk change, in list order.
    fn start_bulk(&mut self, op: BulkOp) -> Task<Message> {
        let Some(selection) = self.vault.selection.as_mut() else {
            return Task::none();
        };
        let queue: std::collections::VecDeque<(usize, u64)> = self
            .vault
            .items
            .iter()
            .filter(|item| selection.ids.contains(&item.id))
            .map(|item| (item.id, item.revision))
            .collect();
        let op = match op {
            BulkOp::Tag(_) => {
                let tag = selection.tag.trim().to_owned();
                if tag.is_empty() {
                    self.report_error("Type a tag to add, then choose Add tag.");
                    return Task::none();
                }
                BulkOp::Tag(tag)
            }
            op => op,
        };
        selection.phase = SelectionPhase::Running(Bulk {
            op,
            total: queue.len(),
            queue,
            reload: false,
        });
        self.next_bulk()
    }

    /// A bulk step failed: keep the chosen items, say how far the run got,
    /// and reload the list so it shows what changed.
    pub(super) fn stop_bulk(&mut self, error: &str) -> Option<Task<Message>> {
        let bulk = self.vault.selection.as_mut()?.stop()?;
        let done = bulk.total - bulk.queue.len() - 1;
        self.report_error(format!(
            "Stopped after {done} of {} items: {error}",
            bulk.total
        ));
        Some(self.load_items())
    }

    /// Send the next bulk change, or report the finished batch.
    fn next_bulk(&mut self) -> Task<Message> {
        let Some(bulk) = self.vault.selection.as_mut().and_then(Selection::bulk_mut) else {
            return Task::none();
        };
        let Some((id, revision)) = bulk.queue.pop_front() else {
            // Done: leave selection mode.
            let bulk = self
                .vault
                .selection
                .take()
                .and_then(|mut selection| selection.stop())
                .expect("checked above");
            let items = if bulk.total == 1 { "item" } else { "items" };
            self.notice = match bulk.op {
                BulkOp::Favorite(true) => {
                    format!("Added {} {items} to favorites.", bulk.total).into()
                }
                BulkOp::Favorite(false) => {
                    format!("Removed {} {items} from favorites.", bulk.total).into()
                }
                BulkOp::Tag(tag) => format!("Tagged {} {items} “{tag}”.", bulk.total).into(),
                BulkOp::Trash => format!(
                    "Moved {} {items} to encrypted trash. Restore them from Tools → Deleted items.",
                    bulk.total
                )
                .into(),
            };
            // Each step's delta already updated the list unless one could not.
            return if bulk.reload {
                self.load_items()
            } else {
                Task::none()
            };
        };
        let command = match &bulk.op {
            BulkOp::Trash => ServerCommand::Delete(Target::Id(id)),
            op => {
                let mut change = TypedUpdate::from(EntryUpdate {
                    target: Target::Id(id),
                    update: EntryChanges::default(),
                    password: None,
                });
                match op {
                    BulkOp::Favorite(value) => change.favorite = Some(*value),
                    BulkOp::Tag(tag) => change.add_tags = vec![tag.clone()],
                    BulkOp::Trash => unreachable!("handled above"),
                }
                ServerCommand::Update(change)
            }
        };
        self.request(Job::Bulk, command, Some(revision))
    }

    /// The item IDs of the current page, in list order.
    pub(super) fn page_rows(&self) -> Vec<usize> {
        let matching = self.matching_items();
        let count = matching.len();
        presentation::Page::items(self.vault.item_page, count)
            .range
            .map(|offset| {
                let index = self.ui.sort.index(offset, count);
                self.vault.items[matching[index]].id
            })
            .collect()
    }

    /// Focus the row after (or before) the focused row `id`, scrolling it into
    /// view first so it is built. At either end of the page, focus leaves the list.
    pub(super) fn move_list_focus(&mut self, id: usize, backwards: bool) -> Task<Message> {
        let rows = self.page_rows();
        let target = rows.iter().position(|&row| row == id).and_then(|position| {
            if backwards {
                position.checked_sub(1)
            } else {
                Some(position + 1).filter(|&next| next < rows.len())
            }
        });
        let Some(position) = target else {
            return Task::done(Message::FocusOutsideList(backwards));
        };
        let top = position as f32 * view::ROW_PITCH;
        let height = self.vault.viewport_height.max(view::ROW_HEIGHT);
        let scroll_y = if top < self.vault.scroll_y {
            top
        } else if top + view::ROW_HEIGHT > self.vault.scroll_y + height {
            top + view::ROW_HEIGHT - height
        } else {
            self.vault.scroll_y
        };
        let focus = iced::widget::operation::focus(view::item_row_id(rows[position]));
        if scroll_y == self.vault.scroll_y {
            return focus;
        }
        self.vault.scroll_y = scroll_y;
        iced::widget::operation::scroll_to(
            "item-list",
            iced::widget::operation::AbsoluteOffset {
                x: 0.0,
                y: scroll_y,
            },
        )
        .chain(focus)
    }

    pub(super) fn load_items(&mut self) -> Task<Message> {
        self.load_items_for(Job::List)
    }

    pub(super) fn load_items_for(&mut self, job: Job) -> Task<Message> {
        if job == Job::List
            && let Some(reply) = self.connection.prefetched.list.take()
        {
            let serial = self.begin(RequestState::busy(job, self.progress_label(job)));
            return self.finish(serial, job, Arc::new(Ok(reply)));
        }
        let command = if job == Job::List {
            first_page_command()
        } else {
            list_command()
        };
        self.request(job, command, None)
    }

    /// Request the whole list after its first page is shown, without marking
    /// the window busy.
    fn load_rest_of_list(&self) -> Task<Message> {
        let (Some(loading), Some(session)) = (&self.vault.loading, &self.connection.session) else {
            return Task::none();
        };
        let (endpoint, session, generation) = (
            self.connection.endpoint,
            session.clone(),
            loading.generation,
        );
        self.list_in_background(list_command(), move |result| {
            Message::ListRest(endpoint, session.clone(), generation, Arc::new(result))
        })
    }

    /// Request a list for the current session without marking the window busy.
    fn list_in_background(
        &self,
        command: ServerCommand,
        reply: impl Fn(Result<Reply, Failure>) -> Message + Send + 'static,
    ) -> Task<Message> {
        let envelope = self.envelope(Job::List, command, None);
        let client = self.connection.client.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || backend::request(&client, envelope))
                    .await
                    .unwrap_or_else(|_| {
                        Err(Failure::from("The item list stopped loading.".to_owned()))
                    })
            },
            reply,
        )
    }

    /// Ask the service for the chosen order when it is not by name and the
    /// list, or the choice, changed since it was last asked for.
    pub(super) fn load_order(&mut self) -> Option<Task<Message>> {
        let sort = self.ui.sort;
        let (field, descending) = sort.requested()?;
        let session = self.connection.session.clone()?;
        let wanted = (sort, self.vault.items_epoch);
        if self.vault.loading.is_some()
            || self.vault.items.is_empty()
            || self.vault.order_requested == Some(wanted)
        {
            return None;
        }
        self.vault.order_requested = Some(wanted);
        let endpoint = self.connection.endpoint;
        Some(
            self.list_in_background(sorted_list_command(field, descending), move |result| {
                Message::ListOrder(endpoint, session.clone(), wanted, Arc::new(result))
            }),
        )
    }

    /// Apply an order requested by [`Self::load_order`], unless the session,
    /// the list or the chosen order changed meanwhile.
    pub(super) fn complete_order(
        &mut self,
        endpoint: u64,
        session: &str,
        wanted: (presentation::ItemSort, u64),
        result: &Result<Reply, Failure>,
    ) {
        if endpoint != self.connection.endpoint
            || self.connection.session.as_deref() != Some(session)
            || self.vault.order_requested != Some(wanted)
            || (self.ui.sort, self.vault.items_epoch) != wanted
        {
            return;
        }
        match listed_page(result, session) {
            Some(page) => self.order_items(wanted.0, page.items.iter().map(|item| item.id)),
            None => {
                self.report_error("The list could not be sorted. Refresh the vault to try again.");
            }
        }
    }

    /// Replace the first page with the whole list loaded by
    /// [`Self::load_rest_of_list`], if it still belongs to the list on screen:
    /// the same service, session and load. Any newer list reply ends the load.
    pub(super) fn complete_list_rest(
        &mut self,
        endpoint: u64,
        session: &str,
        generation: u64,
        result: &Result<Reply, Failure>,
    ) -> Task<Message> {
        if self.vault.loading.as_ref().is_none_or(|loading| {
            loading.generation != generation
                || endpoint != self.connection.endpoint
                || self.connection.session.as_deref() != Some(session)
        }) {
            return Task::none();
        }
        let page = listed_page(result, session);
        self.list_loaded();
        match page {
            Some(page) => {
                self.replace_items(page.items.clone());
                self.vault.items_revision = Some(page.revision);
                self.vault_revision = Some(page.revision).max(self.vault_revision);
            }
            None => {
                self.report_error("Some items could not be loaded. Refresh the vault to try again.")
            }
        }
        Task::none()
    }

    /// The load ended: tags come from the items again, as without a first page.
    fn list_loaded(&mut self) {
        self.vault.loading = None;
        self.vault.facets = None;
        self.vault.items_epoch = presentation::next_epoch();
        self.forget_tags();
    }

    /// Reload the list after saving a new item; the reply carries the saved
    /// item's description so exactly that new item can be opened.
    fn load_saved_list(&mut self, saved: Option<presentation::SavedItem>) -> Task<Message> {
        let envelope = self.envelope(Job::SavedList, list_command(), None);
        let client = self.connection.client.clone();
        self.launch(Job::SavedList, move || {
            let reply = backend::request(&client, envelope)?;
            Ok(match saved {
                Some(saved) => Reply::Saved {
                    reply: Box::new(reply),
                    saved,
                },
                None => reply,
            })
        })
    }

    pub(super) fn open_item(
        &mut self,
        id: usize,
        intent: ItemIntent,
        revision: Option<u64>,
    ) -> Task<Message> {
        self.request(
            Job::OpenItem(id, intent),
            ServerCommand::ManagementItem { id, reveal: false },
            revision,
        )
    }

    /// Attach the chosen file, or save an attachment to the chosen path. The
    /// item must still be the one open when the chooser was shown.
    pub(super) fn attachment_picked(
        &mut self,
        id: usize,
        save: Option<usize>,
        path: String,
    ) -> Task<Message> {
        let Some(item) = self.vault.item.as_ref().filter(|item| item.id == id) else {
            return Task::none();
        };
        let revision = item.revision;
        let command = match save {
            None => AttachmentCommand::Add {
                target: Target::Id(id),
                path,
                name: None,
            },
            Some(index) => match item.attachments.get(index) {
                // The system dialog already confirmed any replacement.
                Some(attachment) => AttachmentCommand::Save {
                    target: Target::Id(id),
                    name: attachment.name.clone(),
                    path,
                    force: true,
                },
                None => return Task::none(),
            },
        };
        self.request(
            Job::Attachment(id),
            ServerCommand::Attachment(command),
            Some(revision),
        )
    }

    pub(super) fn refresh_item(
        &mut self,
        id: usize,
        intent: ItemIntent,
        incremental: bool,
    ) -> Task<Message> {
        if intent == ItemIntent::Edit {
            self.hide_secrets();
            self.vault.editor = Editor::Closed;
            self.workspace.prepared = None;
            self.workspace.clear_inputs();
        }
        self.vault.item = None;
        if incremental {
            self.open_item(id, intent, None)
        } else {
            self.load_items_for(Job::RefreshItem(id, intent))
        }
    }

    pub(super) fn navigate(&mut self, destination: Navigate) -> Task<Message> {
        if self.vault.editor.as_ref().is_some_and(|draft| draft.dirty) {
            self.vault.editor.defer(destination);
            return iced::widget::operation::focus("keep-editing");
        }
        self.hide_secrets();
        self.cancel_passive_read();
        self.notice.clear();
        self.vault.undo_trash = None;
        self.workspace.prepared = None;
        self.workspace.clear_inputs();
        self.vault.close_item();
        match destination {
            Navigate::Select(id) => {
                let revision = self
                    .vault
                    .items
                    .iter()
                    .find(|item| item.id == id)
                    .map(|item| item.revision);
                self.request(
                    Job::Item,
                    ServerCommand::ManagementItem { id, reveal: false },
                    revision,
                )
            }
            Navigate::New => {
                self.ui.editor_advanced = false;
                self.ui.editor_authenticators = false;
                self.vault.editor = Editor::new(Draft::default());
                iced::widget::operation::focus("item-name")
            }
            Navigate::Close => Task::none(),
            Navigate::Refresh => self.load_items(),
        }
    }
}

/// The first page of the list, with the facets for the whole vault: shown at
/// once while the whole list follows in the background.
pub(super) fn first_page_command() -> ServerCommand {
    let mut command = list_command();
    if let ServerCommand::List(filter) = &mut command {
        filter.list.limit = Some(presentation::ITEM_PAGE_SIZE);
        filter.list.include_facets = true;
    }
    command
}

/// The list in a successful background reply for `session`.
fn listed_page<'a>(
    result: &'a Result<Reply, Failure>,
    session: &str,
) -> Option<&'a pm_service::vault::ItemPage> {
    match result {
        Ok(Reply::Server { response, .. })
            if response.code == ResponseCode::Success as i32
                && response.session_id.as_deref() == Some(session) =>
        {
            match &response.payload {
                ResponsePayload::ItemPage(page) => Some(page),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn list_command() -> ServerCommand {
    sorted_list_command(SortField::Name, false)
}

fn sorted_list_command(sort: SortField, descending: bool) -> ServerCommand {
    ServerCommand::List(SearchFilter {
        list: ListOptions {
            sort,
            descending,
            ..Default::default()
        },
        ..Default::default()
    })
}
