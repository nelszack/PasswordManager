//! Explicit two-way merging: without a retained common ancestor no differing
//! field can safely be selected automatically, including deletion and ID reuse.
use super::*;
use crate::cloud::{Choice, ConflictField, ConflictItem, Side};

fn fields(a: &Item, b: &Item) -> Vec<ConflictField> {
    let mut result = Vec::new();
    macro_rules! field {
        ($name:literal, $a:expr, $b:expr, $left:expr, $right:expr) => {
            if $a != $b {
                result.push(ConflictField {
                    field: $name.into(),
                    local: $left,
                    remote: $right,
                });
            }
        };
    }
    field!(
        "name",
        a.entry.name,
        b.entry.name,
        a.entry.name.clone(),
        b.entry.name.clone()
    );
    field!(
        "username",
        a.entry.username,
        b.entry.username,
        a.entry.username.clone().unwrap_or_default(),
        b.entry.username.clone().unwrap_or_default()
    );
    field!(
        "url",
        a.entry.url,
        b.entry.url,
        a.entry.url.clone().unwrap_or_default(),
        b.entry.url.clone().unwrap_or_default()
    );
    macro_rules! protected {
        ($name:literal, $a:expr, $b:expr) => {
            field!(
                $name,
                $a,
                $b,
                "Protected value differs".into(),
                "Protected value differs".into()
            );
        };
    }
    field!(
        "password",
        (&a.entry.password, password_date(a)),
        (&b.entry.password, password_date(b)),
        format!("Protected · changed {}", password_date(a)),
        format!("Protected · changed {}", password_date(b))
    );
    protected!("notes", a.entry.notes, b.entry.notes);
    protected!(
        "metadata",
        (
            &a.metadata.kind,
            &a.metadata.additional_urls,
            &a.metadata.custom_fields
        ),
        (
            &b.metadata.kind,
            &b.metadata.additional_urls,
            &b.metadata.custom_fields
        )
    );
    field!(
        "organization",
        (&a.metadata.tags, a.metadata.favorite),
        (&b.metadata.tags, b.metadata.favorite),
        organization(a),
        organization(b)
    );
    protected!("history", a.history, b.history);
    field!(
        "attachments",
        a.attachments,
        b.attachments,
        attachment_summary(a),
        attachment_summary(b)
    );
    protected!("authenticator", a.authenticator, b.authenticator);
    // Runtime review keys must never create a spurious conflict.
    protected!(
        "duo",
        a.duo.as_ref().map(|d| &d.credentials),
        b.duo.as_ref().map(|d| &d.credentials)
    );
    field!(
        "lifecycle",
        a.lifecycle,
        b.lifecycle,
        lifecycle(a),
        lifecycle(b)
    );
    result
}
fn password_date(item: &Item) -> &Timestamp {
    item.metadata
        .password_changed
        .as_ref()
        .unwrap_or(&item.entry.created)
}
/// Names and sizes only; attachment contents are never shown in a review.
fn attachment_summary(item: &Item) -> String {
    if item.attachments.is_empty() {
        return "No attachments".into();
    }
    item.attachments
        .iter()
        .map(|a| format!("{} ({} bytes)", a.name, a.content.size()))
        .collect::<Vec<_>>()
        .join(", ")
}
fn organization(item: &Item) -> String {
    let tags = if item.metadata.tags.is_empty() {
        "No tags".to_owned()
    } else {
        format!("Tags: {}", item.metadata.tags.join(", "))
    };
    if item.metadata.favorite {
        format!("{tags} · favorite")
    } else {
        tags
    }
}
fn lifecycle(item: &Item) -> String {
    match &item.lifecycle {
        Lifecycle::Active => "Active".into(),
        Lifecycle::Trashed { deleted_at } => format!("Deleted {deleted_at}"),
    }
}
fn label(item: Option<&Item>) -> String {
    item.map_or_else(
        || "Absent (selecting this side removes the item)".into(),
        |i| {
            format!(
                "{} · {} · {} · modified {}",
                i.entry.name,
                i.entry.username.as_deref().unwrap_or(""),
                lifecycle(i),
                i.entry.modified
            )
        },
    )
}
/// Item IDs come from a per-vault counter, so two offline devices can assign
/// the same ID to unrelated new items. Creation times never change after an
/// item is created, so differing ones identify independent items. Both are kept:
/// each such cloud item receives a fresh ID instead of a field-by-field merge.
fn separate_ids(local: &VaultData, remote: &VaultData) -> Result<BTreeMap<ItemId, ItemId>, String> {
    // Never reuse an ID present on either side, even if a counter lags.
    let mut next = local
        .items
        .keys()
        .chain(remote.items.keys())
        .map(|id| id.0.saturating_add(1))
        .fold(local.next_item_id.max(remote.next_item_id), u64::max);
    let mut separate = BTreeMap::new();
    for (id, b) in &remote.items {
        if local
            .items
            .get(id)
            .is_some_and(|a| a.entry.created != b.entry.created)
        {
            separate.insert(
                *id,
                ItemId::try_from(next).map_err(|_| "Item IDs exhausted".to_owned())?,
            );
            next = next.saturating_add(1);
        }
    }
    Ok(separate)
}
fn compare(local: &VaultData, remote: &VaultData) -> Vec<ConflictItem> {
    conflicts(local, remote).collect()
}
/// Each item that needs review, in ID order, built only as it is reached.
fn conflicts<'a>(
    local: &'a VaultData,
    remote: &'a VaultData,
) -> impl Iterator<Item = ConflictItem> + 'a {
    // A vault at the ID limit cannot add items; review it field by field.
    let separate = separate_ids(local, remote).unwrap_or_default();
    let ids: std::collections::BTreeSet<_> = local
        .items
        .keys()
        .chain(remote.items.keys())
        .copied()
        .collect();
    ids.into_iter().filter_map(move |id| {
        let a = local.items.get(&id);
        let b = remote.items.get(&id);
        if let Some(new_id) = separate.get(&id) {
            // Informational: nothing to choose, both items are kept.
            return Some(ConflictItem {
                id: id.0,
                local: label(a),
                remote: format!(
                    "{} · separate item created independently; kept as item {}",
                    label(b),
                    new_id.0
                ),
                fields: vec![],
            });
        }
        let fields = match (a, b) {
            (Some(a), Some(b)) => fields(a, b),
            _ => vec![ConflictField {
                field: "item".into(),
                local: label(a),
                remote: label(b),
            }],
        };
        (!fields.is_empty()).then(|| ConflictItem {
            id: id.0,
            local: label(a),
            remote: label(b),
            fields,
        })
    })
}
/// Whether two snapshots hold the same reviewable contents.
pub(super) fn equivalent(local: &VaultData, remote: &VaultData) -> bool {
    conflicts(local, remote).next().is_none()
}
fn merge(local: &VaultData, remote: &VaultData, choices: &[Choice]) -> Result<VaultData, String> {
    let review = compare(local, remote);
    let mut selected = BTreeMap::new();
    for choice in choices {
        if selected
            .insert((choice.id, choice.field.as_str()), choice.side)
            .is_some()
        {
            return Err("Duplicate conflict choice".into());
        }
    }
    if selected.len() != review.iter().map(|i| i.fields.len()).sum::<usize>() {
        return Err("Choose a side for every differing field".into());
    }
    let revision =
        next_revision(local.revision.max(remote.revision)).ok_or("Vault revision exhausted")?;
    let separate = separate_ids(local, remote)?;
    let mut data = VaultData {
        name_order: query::CachedNameOrder::default(),
        list_results: list_cache::CachedResults::default(),
        search_columns: query::CachedColumns::default(),
        items: local.items.clone(),
        vault_id: local.vault_id,
        next_item_id: local.next_item_id.max(remote.next_item_id),
        revision,
    };
    for (id, new_id) in &separate {
        let mut item = remote.items[id].clone();
        item.entry.id = new_id.public().map_err(|e| e.to_string())?;
        item.strength = CachedStrength::default();
        item.sites = browser::CachedSites::default();
        item.search = query::CachedSearch::default();
        if let Some(duo) = &mut item.duo {
            duo.review_key = None;
        }
        data.items.insert(*new_id, item);
        data.next_item_id = data.next_item_id.max(new_id.0 + 1);
    }
    for row in review {
        let id = ItemId::try_from(row.id).map_err(str::to_owned)?;
        if separate.contains_key(&id) {
            // The local item keeps this ID and its contents; the cloud item
            // moved above. Its revision still moves past both sides, so a
            // stale edit of the cloud item (same ID, often the same revision)
            // cannot pass the revision check and overwrite the local one.
            let item = data.items.get_mut(&id).ok_or("Missing local item")?;
            item.revision = next_revision(item.revision.max(remote.items[&id].revision))
                .ok_or("Item revision exhausted")?;
            continue;
        }
        // Freeze the selected secret's effective age before independently
        // selecting a creation date or the other side's general metadata.
        if let Some(item) = data.items.get_mut(&id) {
            item.metadata.password_changed = Some(password_date(item).clone());
        }
        for field in row.fields {
            let side = selected
                .get(&(row.id, field.field.as_str()))
                .ok_or("Missing or unknown conflict choice")?;
            if field.field == "item" {
                let source = if *side == Side::Local { local } else { remote };
                if let Some(item) = source.items.get(&id) {
                    data.items.insert(id, item.clone());
                } else {
                    data.items.remove(&id);
                }
            } else if *side == Side::Remote {
                let dest = data.items.get_mut(&id).ok_or("Missing local item")?;
                let src = remote.items.get(&id).ok_or("Missing remote item")?;
                match field.field.as_str() {
                    "name" => dest.entry.name = src.entry.name.clone(),
                    "username" => dest.entry.username = src.entry.username.clone(),
                    "password" => {
                        dest.entry.password = src.entry.password.clone();
                        dest.metadata.password_changed = Some(password_date(src).clone());
                    }
                    "url" => dest.entry.url = src.entry.url.clone(),
                    "notes" => dest.entry.notes = src.entry.notes.clone(),
                    "metadata" => {
                        // Organization is reviewed separately as its own field.
                        let changed = dest.metadata.password_changed.clone();
                        let tags = std::mem::take(&mut dest.metadata.tags);
                        let favorite = dest.metadata.favorite;
                        dest.metadata = src.metadata.clone();
                        dest.metadata.password_changed = changed;
                        dest.metadata.tags = tags;
                        dest.metadata.favorite = favorite;
                    }
                    "organization" => {
                        dest.metadata.tags = src.metadata.tags.clone();
                        dest.metadata.favorite = src.metadata.favorite;
                    }
                    "history" => dest.history = src.history.clone(),
                    "attachments" => dest.attachments = src.attachments.clone(),
                    "authenticator" => dest.authenticator = src.authenticator.clone(),
                    "duo" => dest.duo = src.duo.clone(),
                    "lifecycle" => dest.lifecycle = src.lifecycle.clone(),
                    _ => return Err("Unknown conflict field".into()),
                }
            }
        }
        if let Some(item) = data.items.get_mut(&id) {
            item.revision = next_revision(
                local
                    .items
                    .get(&id)
                    .map_or(0, |i| i.revision)
                    .max(remote.items.get(&id).map_or(0, |i| i.revision)),
            )
            .ok_or("Item revision exhausted")?;
            item.entry.modified = Timestamp::now();
            item.strength = CachedStrength::default();
            item.sites = browser::CachedSites::default();
            item.search = query::CachedSearch::default();
            if let Some(duo) = &mut item.duo {
                duo.review_key = None;
            }
        }
    }
    Ok(data)
}
impl Vault {
    /// The cloud copy's state, and the session credentials with the cloud
    /// copy's key block adopted.
    fn conflict_data(
        &self,
        credentials: &VaultCredentials,
        bytes: &[u8],
    ) -> Result<(VaultData, VaultCredentials), String> {
        let mut key = credentials.clone();
        let plaintext = decrypt_file(&mut key, bytes).map_err(|_|
            "Cannot decrypt cloud copy with this session's data key. Download a comparison copy and unlock with its current credentials; both copies preserved.")?;
        let data = persistence::decode_document(&plaintext).map_err(|e| e.to_string())?;
        if data.vault_id != self.vault_id() {
            return Err("Cloud copy has the wrong vault identity".into());
        }
        Ok((data, key))
    }
    pub(crate) fn cloud_conflicts(
        &self,
        credentials: &VaultCredentials,
        bytes: &[u8],
    ) -> Result<Vec<ConflictItem>, String> {
        Ok(compare(
            &self.data,
            &self.conflict_data(credentials, bytes)?.0,
        ))
    }
    /// Merges the cloud copy into this vault by `choices`. Items merge field
    /// by field, but the credential cannot: the key block with the higher
    /// credential generation is kept, and concurrent changes at the same
    /// generation are settled the same way on every device
    /// ([`KeyChoice::between`]). The caller keeps both copies as recovery
    /// copies, so the losing credentials still open one of them.
    pub(crate) fn merge_cloud(
        &self,
        credentials: &VaultCredentials,
        bytes: &[u8],
        choices: &[Choice],
    ) -> Result<sync::PreparedCloud, String> {
        let (cloud, cloud_key) = self.conflict_data(credentials, bytes)?;
        let take_cloud_key = sync::key_choice(credentials, &cloud_key)?.takes_cloud();
        let data = merge(&self.data, &cloud, choices)?;
        drop(cloud);
        let mut plaintext = persistence::encode_document(&data, None).map_err(|e| e.to_string())?;
        // The same encrypted-size limit as every local save.
        persistence::validate_encrypted_size(
            plaintext.len(),
            0,
            persistence::active_vault_limit(),
            "merged vault",
        )
        .map_err(|e| e.to_string())?;
        let mut key = if take_cloud_key {
            cloud_key
        } else {
            credentials.clone()
        };
        let encrypted = try_encrypt_file_in_place(&mut key, std::mem::take(&mut *plaintext))
            .map_err(|e| e.to_string())?;
        Ok(sync::PreparedCloud {
            data,
            bytes: encrypted,
            credentials: key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (Vault, Vault) {
        let local = Vault::from_entries(
            vec![VaultEntry {
                id: 1,
                name: "Local name".into(),
                password: "local-secret".into(),
                username: Some("local-user".into()),
                ..Default::default()
            }],
            None,
        );
        let mut remote = local.clone();
        let item = remote.data.items.get_mut(&ItemId(1)).unwrap();
        item.entry.name = "Cloud name".into();
        item.entry.password = "cloud-secret".into();
        item.lifecycle = Lifecycle::Trashed {
            deleted_at: Timestamp::now(),
        };
        (local, remote)
    }
    fn choices(local: &VaultData, remote: &VaultData, side: Side) -> Vec<Choice> {
        compare(local, remote)
            .iter()
            .flat_map(|i| {
                i.fields.iter().map(move |f| Choice {
                    id: i.id,
                    field: f.field.clone(),
                    side,
                })
            })
            .collect()
    }
    #[test]
    fn a_merge_never_keeps_a_score_for_another_password() {
        let (mut local, mut remote) = pair();
        // An item both sides hold unchanged, scored here.
        let mut unchanged = local.data.items[&ItemId(1)].clone();
        unchanged.entry.id = 2;
        unchanged.entry.name = "Unchanged".into();
        unchanged.entry.password = "Unchanged-Lantern-Quartz-9274!".into();
        unchanged.strength = CachedStrength::default();
        for vault in [&mut local, &mut remote] {
            vault.data.items.insert(ItemId(2), unchanged.clone());
            vault.data.next_item_id = 3;
        }
        let kept = local.data.items[&ItemId(2)].password_score();
        let score = |vault: &Vault| vault.data.items[&ItemId(1)].password_score();
        let (local_score, remote_score) = (score(&local), score(&remote));
        for side in [Side::Local, Side::Remote] {
            let merged = merge(
                &local.data,
                &remote.data,
                &choices(&local.data, &remote.data, side),
            )
            .unwrap();
            let item = &merged.items[&ItemId(1)];
            assert!(
                item.strength.0.get().is_none(),
                "merged items are scored afresh"
            );
            let expected = if side == Side::Local {
                local_score
            } else {
                remote_score
            };
            assert_eq!(item.password_score(), expected);
            // The unchanged item keeps its score: recalled, not rescored.
            crate::vault::audit::SCORED.set(0);
            assert_eq!(merged.items[&ItemId(2)].password_score(), kept);
            assert_eq!(crate::vault::audit::SCORED.take(), 0);
        }
        // After an unlock, scores come from the score file, which knows
        // passwords, not items: the merged-in password is scored, the
        // unchanged ones are recalled.
        let mut local = local;
        for item in local.data.items.values_mut() {
            item.strength = CachedStrength::default();
        }
        let (directory, stored, _) = crate::vault::test::persist_fixture(local, "vault.enc");
        crate::vault::audit::SCORED.set(0);
        stored.audit_snapshot(&AuditOptions::default());
        assert_eq!(crate::vault::audit::SCORED.take(), 2, "and kept");
        drop(stored);
        let reopen = || {
            persistence::lookup_vault_in(
                directory.path(),
                &mut crate::vault::test::key(42),
                Some("vault.enc"),
            )
            .unwrap()
            .unwrap()
            .1
        };
        let mut vault = reopen();
        let mut choices = choices(&vault.data, &remote.data, Side::Local);
        choices
            .iter_mut()
            .find(|c| c.field == "password")
            .unwrap()
            .side = Side::Remote;
        vault.data = merge(&vault.data, &remote.data, &choices).unwrap();
        crate::vault::audit::SCORED.set(0);
        vault.audit_snapshot(&AuditOptions::default());
        assert_eq!(crate::vault::audit::SCORED.take(), 1, "only cloud-secret");
        assert_eq!(vault.data.items[&ItemId(1)].password_score(), remote_score);
        assert_eq!(vault.data.items[&ItemId(2)].password_score(), kept);
        let unmerged = reopen();
        crate::vault::audit::SCORED.set(0);
        unmerged.audit_snapshot(&AuditOptions::default());
        assert_eq!(crate::vault::audit::SCORED.take(), 0, "both recalled");
        assert_eq!(
            unmerged.data.items[&ItemId(1)].password_score(),
            local_score
        );
    }
    #[test]
    fn mixed_choices_preserve_selected_fields_and_redact_secrets() {
        let (local, remote) = pair();
        let serialized = serde_json::to_string(&compare(&local.data, &remote.data)).unwrap();
        assert!(serialized.contains("Local name") && serialized.contains("Cloud name"));
        assert!(!serialized.contains("local-secret") && !serialized.contains("cloud-secret"));
        let mut choices = choices(&local.data, &remote.data, Side::Local);
        choices
            .iter_mut()
            .find(|c| c.field == "password")
            .unwrap()
            .side = Side::Remote;
        let merged = merge(&local.data, &remote.data, &choices).unwrap();
        let item = &merged.items[&ItemId(1)];
        assert_eq!(item.entry.name, "Local name");
        assert_eq!(item.entry.password.expose(), "cloud-secret");
        assert!(item.active());
        assert!(merged.revision > local.data.revision && merged.revision > remote.data.revision);
        assert!(item.revision > remote.data.items[&ItemId(1)].revision);
        assert_eq!(
            local.data.items[&ItemId(1)].entry.password.expose(),
            "local-secret"
        );
    }
    #[test]
    fn organization_and_general_metadata_are_chosen_independently() {
        let (local, mut remote) = pair();
        {
            let item = local.data.items[&ItemId(1)].clone();
            let mut local_item = item;
            local_item.metadata.tags = vec!["Local tag".into()];
            local_item.metadata.favorite = true;
            let mut local = local.clone();
            local.data.items.insert(ItemId(1), local_item);
            let remote_item = remote.data.items.get_mut(&ItemId(1)).unwrap();
            remote_item.metadata.tags = vec!["Cloud tag".into()];
            remote_item.metadata.kind = ItemKind::SecureNote;
            let review = compare(&local.data, &remote.data);
            let fields: Vec<_> = review[0].fields.iter().map(|f| f.field.as_str()).collect();
            assert!(fields.contains(&"organization") && fields.contains(&"metadata"));
            let organization = review[0]
                .fields
                .iter()
                .find(|f| f.field == "organization")
                .unwrap();
            assert_eq!(organization.local, "Tags: Local tag · favorite");
            assert_eq!(organization.remote, "Tags: Cloud tag");
            let mut choices = choices(&local.data, &remote.data, Side::Local);
            choices
                .iter_mut()
                .find(|c| c.field == "metadata")
                .unwrap()
                .side = Side::Remote;
            let merged = merge(&local.data, &remote.data, &choices).unwrap();
            let item = &merged.items[&ItemId(1)];
            assert_eq!(item.metadata.kind, ItemKind::SecureNote);
            assert_eq!(item.metadata.tags, ["Local tag"]);
            assert!(item.metadata.favorite);
        }
    }
    #[test]
    fn incomplete_duplicate_unknown_and_absent_item_choices_are_checked() {
        let (local, mut remote) = pair();
        let mut selected = choices(&local.data, &remote.data, Side::Local);
        assert!(merge(&local.data, &remote.data, &[]).is_err());
        selected.push(selected[0].clone());
        assert!(merge(&local.data, &remote.data, &selected).is_err());
        selected.pop();
        selected[0].field = "unknown".into();
        assert!(merge(&local.data, &remote.data, &selected).is_err());
        remote.data.items.clear();
        let selected = choices(&local.data, &remote.data, Side::Remote);
        assert!(
            merge(&local.data, &remote.data, &selected)
                .unwrap()
                .items
                .is_empty()
        );
        let selected = choices(&local.data, &remote.data, Side::Local);
        assert!(
            merge(&local.data, &remote.data, &selected)
                .unwrap()
                .items
                .contains_key(&ItemId(1))
        );
        let mut data = remote.data;
        data.items = local.data.items.clone();
        data.items.get_mut(&ItemId(1)).unwrap().entry.password = "independent-entry".into();
        data.next_item_id = 12;
        assert!(
            compare(&local.data, &data)
                .iter()
                .any(|i| i.fields.iter().any(|f| f.field == "password"))
        );
        assert_eq!(
            merge(
                &local.data,
                &data,
                &choices(&local.data, &data, Side::Remote)
            )
            .unwrap()
            .next_item_id,
            12
        );
    }
    #[test]
    fn password_age_follows_the_selected_secret_independently_of_other_metadata() {
        for explicit_date in [true, false] {
            let (mut local, mut remote) = pair();
            let old = Timestamp::parse("2020-01-01T00:00:00Z").unwrap();
            let new = Timestamp::parse("2026-01-01T00:00:00Z").unwrap();
            let item = local.data.items.get_mut(&ItemId(1)).unwrap();
            item.entry.created = old.clone();
            item.metadata.password_changed = explicit_date.then_some(old.clone());
            // The same item (same creation time); only the local date may be implicit.
            let item = remote.data.items.get_mut(&ItemId(1)).unwrap();
            item.entry.created = old.clone();
            item.metadata.password_changed = Some(new);
            item.metadata
                .additional_urls
                .push("https://cloud.example".into());
            for secret_side in [Side::Local, Side::Remote] {
                let other = if secret_side == Side::Local {
                    Side::Remote
                } else {
                    Side::Local
                };
                let mut selected = choices(&local.data, &remote.data, Side::Local);
                for choice in &mut selected {
                    choice.side = if choice.field == "password" {
                        secret_side
                    } else {
                        other
                    };
                }
                let merged = merge(&local.data, &remote.data, &selected).unwrap();
                let expected = if secret_side == Side::Local {
                    &local.data
                } else {
                    &remote.data
                };
                assert_eq!(
                    merged.items[&ItemId(1)].entry.password,
                    expected.items[&ItemId(1)].entry.password
                );
                assert_eq!(
                    password_date(&merged.items[&ItemId(1)]),
                    password_date(&expected.items[&ItemId(1)])
                );
            }
        }
    }
    #[test]
    fn independently_created_items_sharing_an_id_are_both_kept() {
        let (local, _) = pair();
        let mut remote = local.data.clone();
        remote.revision += 1;
        // Another device created an unrelated item with the same counter value.
        let item = remote.items.get_mut(&ItemId(1)).unwrap();
        item.entry.name = "Unrelated cloud item".into();
        item.entry.password = "cloud-secret".into();
        item.entry.created = Timestamp::parse("2030-01-01T00:00:00Z").unwrap();
        let review = compare(&local.data, &remote);
        assert_eq!(review.len(), 1);
        assert!(review[0].fields.is_empty(), "nothing to choose");
        assert!(
            review[0].remote.contains("kept as item 2"),
            "{}",
            review[0].remote
        );
        assert!(
            !serde_json::to_string(&review)
                .unwrap()
                .contains("cloud-secret")
        );
        let merged = merge(&local.data, &remote, &[]).unwrap();
        assert_eq!(merged.items.len(), 2);
        let kept = &merged.items[&ItemId(1)];
        assert_eq!(kept.entry, local.data.items[&ItemId(1)].entry);
        // A stale edit of the cloud item at its old revision must not match.
        assert!(kept.revision > local.data.items[&ItemId(1)].revision);
        assert!(kept.revision > remote.items[&ItemId(1)].revision);
        let moved = &merged.items[&ItemId(2)];
        assert_eq!(moved.entry.id, 2);
        assert_eq!(moved.entry.name, "Unrelated cloud item");
        assert_eq!(moved.entry.password.expose(), "cloud-secret");
        assert_eq!(merged.next_item_id, 3);
        // Choices for an informational row are rejected as unknown.
        let stray = [Choice {
            id: 1,
            field: "name".into(),
            side: Side::Remote,
        }];
        assert!(merge(&local.data, &remote, &stray).is_err());
        // An existing item is never overwritten, even if both counters lag.
        let mut local = local.data.clone();
        let mut extra = local.items[&ItemId(1)].clone();
        extra.entry.id = 2;
        local.items.insert(ItemId(2), extra.clone());
        remote.items.insert(ItemId(2), extra);
        let merged = merge(&local, &remote, &[]).unwrap();
        assert_eq!(merged.items.len(), 3);
        assert_eq!(merged.items[&ItemId(3)].entry.name, "Unrelated cloud item");
        assert_eq!(merged.next_item_id, 4);
    }
    #[test]
    fn equivalent_contents_can_reconcile_without_arbitrary_field_choices() {
        let (local, _) = pair();
        let mut remote = local.data.clone();
        remote.revision += 2;
        let item = remote.items.get_mut(&ItemId(1)).unwrap();
        item.revision += 1;
        item.entry.modified = Timestamp::now();
        assert!(compare(&local.data, &remote).is_empty());
        let data = merge(&local.data, &remote, &[]).unwrap();
        assert!(compare(&data, &local.data).is_empty());
        assert!(data.revision > remote.revision);
    }
    #[test]
    fn encrypted_merge_checks_identity_and_key_and_roundtrips() {
        let (local, remote) = pair();
        let credentials = crate::vault::test::key(42);
        let encrypt = |data: &VaultData| {
            let plaintext = persistence::encode_document(data, None).unwrap();
            try_encrypt_file_in_place(&mut credentials.clone(), plaintext.to_vec()).unwrap()
        };
        let bytes = encrypt(&remote.data);
        let selected = choices(&local.data, &remote.data, Side::Remote);
        let merged = local.merge_cloud(&credentials, &bytes, &selected).unwrap();
        let data = local.conflict_data(&credentials, &merged.bytes).unwrap().0;
        assert_eq!(
            data.items[&ItemId(1)].entry.password.expose(),
            "cloud-secret"
        );
        assert!(!data.items[&ItemId(1)].active());
        let mut wrong = remote.data;
        wrong.vault_id = [99; 16];
        assert!(
            local
                .cloud_conflicts(&credentials, &encrypt(&wrong))
                .is_err()
        );
        let mut corrupt = bytes;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(
            local
                .merge_cloud(&credentials, &corrupt, &selected)
                .is_err()
        );
    }
}

#[cfg(test)]
mod site_cache_tests {
    use super::*;
    #[test]
    fn cloud_merge_discards_cached_origins_before_matching_again() {
        let local = Vault::from_entries(
            vec![VaultEntry {
                id: 1,
                name: "Synthetic".into(),
                url: Some("https://old.example.invalid".into()),
                ..Default::default()
            }],
            None,
        );
        assert_eq!(local.browser_logins("https://old.example.invalid").len(), 1);
        let mut remote = local.data.clone();
        remote.items.get_mut(&ItemId(1)).unwrap().entry.url =
            Some("https://new.example.invalid".into());
        let choices: Vec<_> = compare(&local.data, &remote)
            .into_iter()
            .flat_map(|item| {
                item.fields.into_iter().map(move |field| Choice {
                    id: item.id,
                    field: field.field,
                    side: Side::Remote,
                })
            })
            .collect();
        let mut merged = Vault::memory();
        merged.data = merge(&local.data, &remote, &choices).unwrap();
        assert!(
            merged
                .browser_logins("https://old.example.invalid")
                .is_empty()
        );
        assert_eq!(
            merged.browser_logins("https://new.example.invalid").len(),
            1
        );
        assert_eq!(local.browser_logins("https://old.example.invalid").len(), 1);
    }
}
