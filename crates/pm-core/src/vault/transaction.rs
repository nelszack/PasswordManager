use super::*;

pub(super) enum TransactionScope {
    Entry(usize),
    Items(HashSet<ItemId>),
    /// Items the transaction deletes. Nothing is staged for them: absence from
    /// the staged overlay is the deletion, so they are never copied.
    Remove(HashSet<ItemId>),
}

impl Vault {
    /// Stage only affected complete items. The live aggregate is untouched until
    /// atomic replacement commits, so errors and panics need no rollback engine.
    pub(super) fn transaction<T>(
        &mut self,
        scope: TransactionScope,
        key: &mut VaultCredentials,
        mutate: impl FnOnce(&mut Vault) -> Result<(bool, T), VaultError>,
    ) -> Result<T, VaultError> {
        let (selected, stage) = match scope {
            TransactionScope::Entry(id) => (HashSet::from([ItemId::from_public(id)?]), true),
            TransactionScope::Items(ids) => (ids, true),
            TransactionScope::Remove(ids) => (ids, false),
        };
        let mut staged = Vault {
            data: VaultData {
                name_order: query::CachedNameOrder::default(),
                list_results: list_cache::CachedResults::default(),
                search_columns: query::CachedColumns::default(),
                vault_id: self.data.vault_id,
                items: if stage {
                    selected
                        .iter()
                        .filter_map(|id| self.data.items.get(id).map(|item| (*id, item.clone())))
                        .collect()
                } else {
                    Default::default()
                },
                next_item_id: self.data.next_item_id,
                revision: self.data.revision,
            },
            store: VaultStore::Memory,
            metadata: self.metadata.clone(),
        };
        let (changed, result) = mutate(&mut staged)?;
        if !changed {
            return Ok(result);
        }
        staged.data.revision = next_revision(self.data.revision)
            .ok_or_else(|| VaultError::Conflict("vault revision exhausted".into()))?;
        // A strength score belongs to exactly one password: an item keeps its
        // cache only while the password is unchanged.
        let mut rescored = Vec::new();
        for (id, item) in &mut staged.data.items {
            let old = self.data.items.get(id);
            match old {
                Some(old) if old.entry.password == item.entry.password => {
                    item.strength = old.strength.clone();
                }
                _ => {
                    item.strength = CachedStrength::default();
                    if item.active() && !item.entry.password.is_empty() {
                        rescored.push(*id);
                    }
                }
            }
            if let Some(old) = old
                && old.entry.url == item.entry.url
                && old.metadata.additional_urls == item.metadata.additional_urls
            {
                item.sites = old.sites.clone();
            }
            if old != Some(item) {
                item.revision = old
                    .map_or(Some(1), |i| next_revision(i.revision))
                    .ok_or_else(|| VaultError::Conflict("item revision exhausted".into()))?;
            }
        }
        let write = self
            .store
            .commit_overlay(&self.data, &staged.data, &selected, key);
        if write
            .as_ref()
            .map_or_else(|error| error.committed(), |_| true)
        {
            // A single add or edit is scored as it is written (off the
            // vault queue), so a later audit or weak list, in this session or
            // the next, needs no zxcvbn run for it. Batches (imports) are left
            // to the audit.
            if let [id] = rescored[..]
                && let Some(file) = self.store.strength_file(self.data.vault_id)
                && let Some(item) = staged.data.items.get(&id)
            {
                file.score_later(item.entry.password.clone(), item.strength.clone());
            }
            let mut ids = std::collections::BTreeSet::new();
            for id in selected.iter().chain(staged.data.items.keys()) {
                ids.insert(*id);
                if ids.len() > 256 {
                    break;
                }
            }
            self.metadata.changes = (ids.len() <= 256).then(|| {
                (
                    self.data.revision,
                    staged.data.revision,
                    ids.into_iter()
                        .map(|id| id.public().expect("validated item ID"))
                        .collect(),
                )
            });
            self.data
                .search_columns
                .changed(&self.data.items, &selected, &staged.data.items);
            for id in selected {
                self.data.items.remove(&id);
            }
            self.data.name_order.0.take();
            self.data.items.append(&mut staged.data.items);
            self.data.next_item_id = staged.data.next_item_id;
            self.data.revision = staged.data.revision;
        }
        write?;
        Ok(result)
    }
    /// Apply related edits atomically with one encryption and durable replacement.
    /// Every target is resolved against the initial snapshot; errors commit nothing.
    pub fn update_many(
        &mut self,
        changes: Vec<TypedUpdate>,
        key: &mut VaultCredentials,
        history_limit: usize,
    ) -> Result<bool, VaultError> {
        let mut selected = HashSet::new();
        let mut resolved = Vec::with_capacity(changes.len());
        for change in changes {
            let id = self
                .entry_id(&change.entry.target)?
                .ok_or_else(|| VaultError::NotFound("batch target not found".into()))?;
            selected.insert(ItemId::from_public(id)?);
            resolved.push((id, change));
        }
        self.transaction(TransactionScope::Items(selected), key, |staged| {
            let mut changed = false;
            for (id, change) in resolved {
                changed |= staged.apply_typed_update(id, change, history_limit)?;
            }
            Ok((changed, changed))
        })
    }
    pub(crate) fn next_entry_id(&self) -> Result<usize, VaultError> {
        ItemId::try_from(self.data.next_item_id)
            .map_err(|e| VaultError::Validation(e.into()))?
            .public()
    }
    pub(super) fn allocate_entry_id(&mut self) -> Result<usize, VaultError> {
        let id = self.next_entry_id()?;
        self.data.next_item_id = self
            .data
            .next_item_id
            .checked_add(1)
            .ok_or_else(|| VaultError::InvalidInput("item ID space exhausted".into()))?;
        Ok(id)
    }
}

impl Vault {
    pub fn bulk_edit(
        &mut self,
        ids: Vec<usize>,
        base_revision: u64,
        action: crate::types::BulkAction,
        key: &mut VaultCredentials,
    ) -> Result<bool, VaultError> {
        use crate::types::BulkAction;
        if self.data.revision != base_revision {
            return Err(VaultError::Conflict(
                "Vault changed; refresh the selection before applying it".into(),
            ));
        }
        let selected: HashSet<_> = ids.iter().copied().collect();
        if ids.is_empty() || ids.len() > 1000 || selected.len() != ids.len() {
            return Err(VaultError::Validation(
                "Select between 1 and 1000 distinct items".into(),
            ));
        }
        for &id in &ids {
            self.require_target(&Target::Id(id))?;
        }
        match action {
            BulkAction::AddTags { mut tags } => {
                item_rules::normalize_tags(&mut tags)?;
                if tags.is_empty() {
                    return Err(VaultError::Validation("Enter at least one tag".into()));
                }
                let changes = ids
                    .into_iter()
                    .map(|id| {
                        let mut change = TypedUpdate::from(crate::types::EntryUpdate {
                            target: Target::Id(id),
                            update: EntryChanges::default(),
                            password: None,
                        });
                        change.add_tags = tags.clone();
                        change
                    })
                    .collect();
                self.update_many(changes, key, 0)
            }
            BulkAction::Trash => self.transaction(
                TransactionScope::Items(
                    ids.into_iter()
                        .map(ItemId::from_public)
                        .collect::<Result<_, _>>()?,
                ),
                key,
                |staged| {
                    let deleted_at = Timestamp::now();
                    for item in staged.data.items.values_mut() {
                        item.lifecycle = Lifecycle::Trashed {
                            deleted_at: deleted_at.clone(),
                        };
                    }
                    Ok((true, true))
                },
            ),
        }
    }
}
