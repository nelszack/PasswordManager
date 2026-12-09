use super::*;

impl Vault {
    #[cfg(test)]
    pub fn add_entry(
        &mut self,
        info: PasswordEntry,
        key: &mut VaultCredentials,
    ) -> Result<bool, VaultError> {
        self.add_typed_entry(
            TypedEntry {
                entry: info,
                kind: ItemKind::Login,
                additional_urls: vec![],
                custom_fields: vec![],
                tags: vec![],
                favorite: false,
            },
            key,
        )
    }
    pub fn add_typed_entry(
        &mut self,
        request: TypedEntry,
        key: &mut VaultCredentials,
    ) -> Result<bool, VaultError> {
        let mut request = request;
        if let Err(error) = item_rules::normalize_new_fields(&mut request.custom_fields)
            .and_then(|()| item_rules::normalize_tags(&mut request.tags))
        {
            request.zeroize();
            return Err(error);
        }
        self.insert_item(request, key)
    }
    /// Stores a passkey record. Only the passkey workflow may write the reserved
    /// field; it is validated by the caller before reaching the vault.
    pub(crate) fn add_passkey_entry(
        &mut self,
        request: TypedEntry,
        key: &mut VaultCredentials,
    ) -> Result<bool, VaultError> {
        if !request
            .custom_fields
            .iter()
            .any(|f| f.name == crate::passkey::FIELD)
        {
            return Err(VaultError::InvalidInput("Missing passkey record".into()));
        }
        self.insert_item(request, key)
    }
    fn insert_item(
        &mut self,
        mut request: TypedEntry,
        key: &mut VaultCredentials,
    ) -> Result<bool, VaultError> {
        let checked = item_rules::check_name(&request.entry.name).and_then(|()| {
            let mut urls = request.entry.url.iter().chain(&request.additional_urls);
            urls.try_for_each(|url| item_rules::check_url(url))
        });
        if let Err(error) = checked {
            request.zeroize();
            return Err(error);
        }
        let TypedEntry {
            entry: info,
            kind,
            additional_urls,
            custom_fields,
            tags,
            favorite,
        } = request;
        let mut info = Zeroizing::new(info);
        info.url = info
            .url
            .take()
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty());
        let wanted =
            item_rules::identity_of(&info.name, info.username.as_deref(), info.url.as_deref());
        if self.duplicate_of(&wanted, None).is_some() {
            return Ok(false);
        }
        let mut urls = Vec::new();
        for url in additional_urls {
            let url = url.trim();
            if !url.is_empty() && info.url.as_deref() != Some(url) && !urls.iter().any(|s| s == url)
            {
                urls.push(url.to_owned());
            }
        }
        let id = self.next_entry_id()?;
        self.transaction(TransactionScope::Entry(id), key, |vault| {
            let id = vault.allocate_entry_id()?;
            let now = Timestamp::now();
            let metadata = EntryMetadata {
                kind,
                additional_urls: urls,
                password_changed: (!info.password.is_empty()).then(|| now.clone()),
                custom_fields,
                tags,
                favorite,
            };
            let entry = VaultEntry {
                id,
                name: std::mem::take(&mut info.name),
                username: info.username.take(),
                password: std::mem::take(&mut info.password),
                url: info.url.take(),
                notes: info.notes.take(),
                created: now.clone(),
                modified: now,
            };
            let item = Item::new(entry, metadata);
            item_rules::check_item_limits(&item, None)?;
            vault.data.items.insert(ItemId::from_public(id)?, item);
            Ok((true, true))
        })
    }
    pub fn delete_entry(
        &mut self,
        target: Target,
        key: &mut VaultCredentials,
    ) -> Result<bool, VaultError> {
        let Some(id) = self.entry_id(&target)? else {
            return Ok(false);
        };
        self.transaction(TransactionScope::Entry(id), key, |v| {
            let item = v.item_mut(id).expect("selected item");
            item.lifecycle = Lifecycle::Trashed {
                deleted_at: Timestamp::now(),
            };
            Ok((true, true))
        })
    }
    #[cfg(any(test, feature = "fixtures"))]
    pub fn update_entry_with_limit(
        &mut self,
        entry: EntryUpdate,
        key: &mut VaultCredentials,
        limit: usize,
    ) -> Result<bool, VaultError> {
        self.update_typed_entry_with_limit(entry.into(), key, limit)
    }
    pub fn update_typed_entry_with_limit(
        &mut self,
        change: TypedUpdate,
        key: &mut VaultCredentials,
        limit: usize,
    ) -> Result<bool, VaultError> {
        let Some(id) = self.entry_id(&change.entry.target)? else {
            let mut change = change;
            change.entry.zeroize();
            return Ok(false);
        };
        self.transaction(TransactionScope::Entry(id), key, |vault| {
            let changed = vault.apply_typed_update(id, change, limit)?;
            Ok((changed, changed))
        })
    }
    /// Apply to already-staged data. The caller owns identity resolution and
    /// commit; an error leaves the staged copy to be discarded.
    pub(super) fn apply_typed_update(
        &mut self,
        id: usize,
        mut change: TypedUpdate,
        limit: usize,
    ) -> Result<bool, VaultError> {
        let before = self
            .item(id)
            .ok_or_else(|| VaultError::NotFound("item not found".into()))?;
        let checked = (|| {
            if before.is_passkey() {
                return Err(VaultError::InvalidInput(
                    "Passkey records cannot be edited as ordinary items".into(),
                ));
            }
            if let Some(name) = &change.entry.update.name {
                item_rules::check_name(name)?;
            }
            for url in change.entry.update.url.iter().chain(&change.add_url) {
                item_rules::check_url(url)?;
            }
            item_rules::normalize_tags(&mut change.add_tags)?;
            item_rules::normalize_new_fields(&mut change.set_fields)
        })();
        if let Err(error) = checked {
            change.zeroize();
            return Err(error);
        }
        let identity = item_rules::identity(&before.entry);
        let before = item_rules::Shape::of(before);
        let changed = self.apply_validated_update(id, change, limit);
        let after = self.item(id).expect("updated item");
        item_rules::check_item_limits(after, Some(before))?;
        // Only a change of identity is checked, so duplicates saved before
        // this rule stay editable.
        let now = item_rules::identity(&after.entry);
        if after.active() && now != identity && self.duplicate_of(&now, Some(id)).is_some() {
            return Err(VaultError::Conflict(item_rules::DUPLICATE.into()));
        }
        Ok(changed)
    }
    fn apply_validated_update(&mut self, id: usize, change: TypedUpdate, limit: usize) -> bool {
        let TypedUpdate {
            entry: change,
            kind,
            add_url,
            remove_url,
            clear_urls,
            set_fields,
            remove_fields,
            clear_fields,
            add_tags,
            remove_tags,
            clear_tags,
            favorite,
        } = change;
        let mut change = Zeroizing::new(change);
        let changed_password = change
            .password
            .as_ref()
            .is_some_and(|p| p.as_str() != self.item(id).unwrap().entry.password.as_str());
        if changed_password {
            let old = self.item(id).unwrap().entry.password.clone();
            self.push_password_history_with_limit(id, old, limit);
        }
        let entry = &mut self.item_mut(id).unwrap().entry;
        // Keep the existing primary while applying a replacement so an
        // identical URL list remains a no-op. Clear it only when the
        // request supplies no replacement primary.
        let mut changed = clear_urls && change.update.url.is_none() && entry.url.take().is_some();
        let update = std::mem::take(&mut change.update);
        changed |= apply_update(entry, update, change.password.take());
        if !clear_urls && entry.url.as_ref().is_some_and(|u| remove_url.contains(u)) {
            entry.url = None;
            changed = true;
        }
        let primary_url = entry.url.clone();
        let metadata_changed = self.apply_metadata_update(
            id,
            MetadataUpdate {
                kind,
                add_tags: &add_tags,
                remove_tags: &remove_tags,
                clear_tags,
                favorite,
                add_urls: &add_url,
                remove_urls: &remove_url,
                clear_urls,
                primary_url: primary_url.as_deref(),
                password_changed: changed_password,
                set_fields: &set_fields,
                remove_fields: &remove_fields,
                clear_fields,
            },
        );
        if changed || metadata_changed {
            self.item_mut(id).unwrap().entry.modified = Timestamp::now();
        }
        changed || metadata_changed
    }
    fn apply_metadata_update(&mut self, id: usize, update: MetadataUpdate<'_>) -> bool {
        let Some(item) = self.item_mut(id) else {
            return false;
        };
        let record = &mut item.metadata;
        let before = record.clone();
        if let Some(kind) = update.kind {
            record.kind = kind;
        }
        if update.clear_tags {
            record.tags.clear();
        }
        record.tags.retain(|t| {
            !update
                .remove_tags
                .iter()
                .any(|r| t.eq_ignore_ascii_case(r.trim()))
        });
        for tag in update.add_tags {
            if !record.has_tag(tag) {
                record.tags.push(tag.clone());
            }
        }
        if let Some(favorite) = update.favorite {
            record.favorite = favorite;
        }
        if update.clear_urls {
            record.additional_urls.clear();
        }
        let primary_url = update.primary_url.map(str::trim);
        record
            .additional_urls
            .retain(|u| !update.remove_urls.contains(u) && primary_url != Some(u.as_str()));
        for url in update.add_urls {
            let url = url.trim();
            if !url.is_empty()
                && primary_url != Some(url)
                && !record.additional_urls.iter().any(|saved| saved == url)
            {
                record.additional_urls.push(url.into());
            }
        }
        if update.password_changed {
            record.password_changed = Some(Timestamp::now());
        }
        if update.clear_fields {
            record.custom_fields.clear();
        }
        record.custom_fields.retain(|f| {
            !update
                .remove_fields
                .iter()
                .any(|n| f.name.eq_ignore_ascii_case(n.trim()))
        });
        for field in update.set_fields {
            if let Some(old) = record
                .custom_fields
                .iter_mut()
                .find(|f| f.name.eq_ignore_ascii_case(&field.name))
            {
                *old = field.clone();
            } else {
                record.custom_fields.push(field.clone());
            }
        }
        *record != before
    }
}
pub(super) fn apply_update(
    entry: &mut VaultEntry,
    mut update: EntryChanges,
    password: Option<SecretString>,
) -> bool {
    let mut changed = false;
    if let Some(value) = update.name.take()
        && entry.name != value
    {
        entry.name = value;
        changed = true;
    }
    if let Some(value) = update.username.take() {
        let value = (!value.is_empty()).then_some(value);
        if entry.username != value {
            entry.username = value;
            changed = true;
        }
    }
    if let Some(value) = update.url.take()
        && entry.url.as_ref() != Some(&value)
    {
        entry.url = Some(value);
        changed = true;
    }
    if let Some(value) = update.notes.take() {
        let value = (!value.is_empty()).then_some(value);
        if entry.notes != value {
            entry.notes = value;
            changed = true;
        }
    }
    if let Some(value) = password
        && entry.password != value
    {
        entry.password = value;
        changed = true;
    }
    if changed {
        entry.modified = Timestamp::now();
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Vault, VaultCredentials, usize) {
        let mut vault = Vault::memory();
        let mut credentials = VaultCredentials::default();
        vault
            .add_typed_entry(
                TypedEntry {
                    entry: PasswordEntry {
                        name: "URL fixture".into(),
                        username: None,
                        password: "secret".into(),
                        url: Some("https://primary.test".into()),
                        notes: None,
                        copy: false,
                    },
                    kind: ItemKind::Login,
                    additional_urls: vec!["https://additional.test".into()],
                    custom_fields: vec![],
                    tags: vec![],
                    favorite: false,
                },
                &mut credentials,
            )
            .unwrap();
        let id = vault
            .entry_id(&Target::Name("URL fixture".into()))
            .unwrap()
            .unwrap();
        (vault, credentials, id)
    }

    fn change(id: usize) -> TypedUpdate {
        TypedUpdate::from(EntryUpdate {
            target: Target::Id(id),
            update: EntryChanges::default(),
            password: None,
        })
    }

    #[test]
    fn identical_full_url_replacement_preserves_revisions_and_modified_time() {
        let (mut vault, mut credentials, id) = fixture();
        let before = vault.clone();
        let mut replacement = change(id);
        replacement.clear_urls = true;
        replacement.entry.update.url = Some("https://primary.test".into());
        replacement.add_url = vec!["https://additional.test".into()];
        assert!(
            !vault
                .update_typed_entry_with_limit(replacement, &mut credentials, 10)
                .unwrap()
        );
        assert_eq!(vault, before);
    }

    #[test]
    fn full_url_replacement_keeps_primary_and_clearing_still_removes_all_urls() {
        let (mut vault, mut credentials, id) = fixture();
        let mut replacement = change(id);
        replacement.clear_urls = true;
        replacement.entry.update.url = Some("https://new.test".into());
        replacement.add_url = vec!["https://new.test".into(), "https://extra.test".into()];
        assert!(
            vault
                .update_typed_entry_with_limit(replacement, &mut credentials, 10)
                .unwrap()
        );
        assert_eq!(
            vault.item(id).unwrap().entry.url.as_deref(),
            Some("https://new.test")
        );
        assert_eq!(
            vault.metadata(id).unwrap().additional_urls,
            vec!["https://extra.test"]
        );
        assert_eq!(
            vault.management_item(id, false).unwrap().urls,
            vec!["https://new.test", "https://extra.test"]
        );

        let mut clear = change(id);
        clear.clear_urls = true;
        assert!(
            vault
                .update_typed_entry_with_limit(clear, &mut credentials, 10)
                .unwrap()
        );
        assert!(vault.item(id).unwrap().entry.url.is_none());
        assert!(vault.metadata(id).unwrap().additional_urls.is_empty());
    }

    #[test]
    fn additional_urls_never_duplicate_the_existing_or_replaced_primary() {
        let (mut vault, mut credentials, id) = fixture();
        let mut duplicate = change(id);
        duplicate.add_url = vec![" https://primary.test ".into()];
        assert!(
            !vault
                .update_typed_entry_with_limit(duplicate, &mut credentials, 10)
                .unwrap()
        );
        assert_eq!(
            vault.metadata(id).unwrap().additional_urls,
            vec!["https://additional.test"]
        );

        let mut promote = change(id);
        promote.entry.update.url = Some("https://additional.test".into());
        promote.add_url = vec!["https://additional.test".into()];
        assert!(
            vault
                .update_typed_entry_with_limit(promote, &mut credentials, 10)
                .unwrap()
        );
        assert_eq!(
            vault.item(id).unwrap().entry.url.as_deref(),
            Some("https://additional.test")
        );
        assert!(vault.metadata(id).unwrap().additional_urls.is_empty());
    }
}
