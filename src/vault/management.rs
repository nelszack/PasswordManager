use super::*;
impl Vault {
    pub(super) fn summary(&self, item: &Item) -> ItemSummary {
        ItemSummary {
            id: item.entry.id,
            revision: item.revision,
            name: item.entry.name.clone(),
            username: item.entry.username.clone(),
            kind: item.metadata.kind,
            urls: item.urls().map(str::to_owned).collect(),
            has_totp: item.authenticator.is_some(),
            has_duo: item.duo.is_some(),
            tags: item.metadata.tags.clone(),
            favorite: item.metadata.favorite,
        }
    }
    pub fn selection(
        &self,
        ids: &[usize],
    ) -> Result<pm_contracts::vault::ItemSelection, VaultError> {
        if ids.len() > 1000 || ids.iter().copied().collect::<HashSet<_>>().len() != ids.len() {
            return Err(VaultError::Validation(
                "Select at most 1000 distinct items".into(),
            ));
        }
        Ok(pm_contracts::vault::ItemSelection {
            revision: self.data.revision,
            ids: ids
                .iter()
                .copied()
                .filter(|id| self.item(*id).is_some_and(Item::active))
                .collect(),
        })
    }
    pub fn management_list(&self, filter: SearchFilter) -> Result<ItemPage, VaultError> {
        if filter
            .list
            .limit
            .is_some_and(|limit| limit == 0 || limit > 1000)
        {
            return Err(VaultError::Validation(
                "List page size must be between 1 and 1000".into(),
            ));
        }
        if filter.list.cursor.is_some() && filter.list.limit.is_none() {
            return Err(VaultError::Validation(
                "A list cursor requires a page size".into(),
            ));
        }
        let (items, total, cursor) = if let Some(token) = &filter.list.cursor {
            let clean = SearchFilter {
                list: ListOptions {
                    offset: filter.list.offset,
                    limit: filter.list.limit,
                    include_facets: filter.list.include_facets,
                    cursor: Some(token.clone()),
                    ..Default::default()
                },
                ..Default::default()
            };
            if filter != clean {
                return Err(VaultError::Validation(
                    "A list cursor cannot be combined with search filters or ordering".into(),
                ));
            }
            let set = self
                .data
                .list_results
                .find(token)
                .filter(|set| set.revision == self.data.revision)
                .ok_or_else(|| VaultError::Conflict(list_cache::CURSOR_EXPIRED.into()))?;
            let items = set
                .ids
                .iter()
                .skip(filter.list.offset)
                .take(filter.list.limit.unwrap())
                .map(|&id| {
                    self.item(id)
                        .filter(|item| item.active())
                        .map(|item| self.summary(item))
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| VaultError::Conflict(list_cache::CURSOR_EXPIRED.into()))?;
            (items, set.ids.len(), Some(set.token()))
        } else {
            let matches = self.apply_list_options(self.search_items(&filter), &filter.list);
            let total = matches.len();
            let cursor = if filter.list.cache_results && filter.list.limit.is_some() {
                self.data
                    .list_results
                    .insert(
                        self.data.revision,
                        matches.iter().map(|item| item.entry.id).collect(),
                        &filter,
                    )
                    .map(|set| set.token())
            } else {
                None
            };
            let items = matches
                .into_iter()
                .skip(filter.list.offset)
                .take(filter.list.limit.unwrap_or(usize::MAX))
                .map(|item| self.summary(item))
                .collect();
            (items, total, cursor)
        };
        let facets = filter.list.include_facets.then(|| self.list_facets());
        Ok(ItemPage {
            cursor,
            items,
            total,
            revision: self.data.revision,
            facets,
        })
    }
    pub(super) fn list_facets(&self) -> pm_contracts::vault::ListFacets {
        let mut total = 0;
        let mut tags = std::collections::BTreeSet::new();
        let mut duo_accounts = Vec::new();
        for item in self.active_items() {
            total += 1;
            tags.extend(item.metadata.tags.iter().map(String::as_str));
            if item.duo.is_some() {
                duo_accounts.push(pm_contracts::vault::ItemLabel {
                    id: item.entry.id,
                    name: item.entry.name.clone(),
                });
            }
        }
        duo_accounts.sort_by_cached_key(|item| item.name.to_lowercase());
        pm_contracts::vault::ListFacets {
            total,
            tags: tags.into_iter().map(str::to_owned).collect(),
            duo_accounts,
        }
    }
    pub fn management_item(&self, id: usize, reveal: bool) -> Result<ItemDetail, VaultError> {
        let item = self
            .item(id)
            .filter(|i| i.active())
            .ok_or_else(|| VaultError::NotFound(format!("no item has ID {id}")))?;
        let e = &item.entry;
        Ok(ItemDetail {
            id,
            revision: item.revision,
            name: e.name.clone(),
            username: e.username.clone(),
            kind: item.metadata.kind,
            urls: item.urls().map(str::to_owned).collect(),
            notes: e.notes.clone(),
            password: reveal.then(|| e.password.clone()),
            has_secret: !e.password.is_empty(),
            fields: item
                .metadata
                .custom_fields
                .iter()
                .filter(|f| !item_rules::is_reserved_field(&f.name))
                .map(|f| ItemField {
                    name: f.name.clone(),
                    secret: f.secret,
                    value: (!f.secret || reveal).then(|| f.value.clone()),
                })
                .collect(),
            has_totp: item.authenticator.is_some(),
            has_duo: item.duo.is_some(),
            otp_mode: item.authenticator.as_ref().map(|a| match a.state {
                AuthenticatorState::Totp(_) => crate::types::OtpMode::Totp,
                AuthenticatorState::Hotp { .. } => crate::types::OtpMode::Hotp,
            }),
            is_passkey: item.is_passkey(),
            tags: item.metadata.tags.clone(),
            favorite: item.metadata.favorite,
            attachments: item.attachments.iter().map(Attachment::info).collect(),
            created: e.created.to_string(),
            modified: e.modified.to_string(),
        })
    }
    pub fn target_detail(&self, target: &Target, reveal: bool) -> Result<ItemDetail, VaultError> {
        let id = self.require_target(target)?.entry.id;
        self.management_item(id, reveal)
    }
}

impl Vault {
    pub(crate) fn mutation_changes(&self) -> Option<pm_contracts::vault::ItemChanges> {
        let (base_revision, revision, ids) = self.metadata.changes.as_ref()?;
        let mut changes = pm_contracts::vault::ItemChanges {
            base_revision: *base_revision,
            revision: *revision,
            items: Vec::new(),
            removed: Vec::new(),
        };
        // Include the envelope/removal IDs and each URL's MessagePack prefix,
        // not just string contents: many short URLs can otherwise exceed the cap.
        let mut bytes = 128usize.saturating_add(ids.len().saturating_mul(16));
        for &id in ids {
            let item = self.item(id);
            if let Some(item) = item {
                bytes = bytes
                    .saturating_add(item.entry.name.len())
                    .saturating_add(item.entry.username.as_ref().map_or(0, String::len))
                    .saturating_add(
                        item.urls()
                            .map(|url| url.len().saturating_add(8))
                            .sum::<usize>(),
                    )
                    .saturating_add(512);
                if bytes > 64 * 1024 {
                    return None;
                }
            }
            match item.filter(|item| item.active()) {
                Some(item) => changes.items.push(self.summary(item)),
                None => changes.removed.push(id),
            }
        }
        Some(changes)
    }
}
