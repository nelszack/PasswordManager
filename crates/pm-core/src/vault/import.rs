use super::totp::normalize_totp_configuration;
use super::*;
mod formats;
mod json;

/// Third-party JSON has no secret-typed fields. Erase its transient strings too
/// after conversion, including validation/error paths.
struct SensitiveJson(serde_json::Value);
impl SensitiveJson {
    /// Move the value out, leaving `null` behind.
    fn take(&mut self) -> serde_json::Value {
        std::mem::take(&mut self.0)
    }
    /// The wrapped object; only ever called on wrappers built as objects.
    fn object(&mut self) -> &mut serde_json::Map<String, serde_json::Value> {
        self.0.as_object_mut().expect("wraps a JSON object")
    }
}
/// Records reach this only after the outline accepted them, so building the
/// value cannot fail part-way.
impl<'de> Deserialize<'de> for SensitiveJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        serde_json::Value::deserialize(deserializer).map(Self)
    }
}
impl std::ops::Deref for SensitiveJson {
    type Target = serde_json::Value;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for SensitiveJson {
    fn drop(&mut self) {
        crate::secret::wipe_json(&mut self.0);
    }
}

#[derive(Default)]
struct ImportLosses {
    source: item_rules::ImportSource,
    unsupported: usize,
    count: usize,
    messages: Vec<String>,
    source_positions: Vec<usize>,
}

impl ImportLosses {
    fn warn(&mut self, item: usize, message: &str) {
        self.count += 1;
        if self.messages.len() < 100 {
            self.messages.push(format!("Source item {item}: {message}"));
        }
    }
}

fn imported_timestamp(
    value: Option<String>,
    index: usize,
    label: &str,
    losses: &mut ImportLosses,
) -> Timestamp {
    match value {
        None => Timestamp::now(),
        Some(value) => match Timestamp::parse(&value) {
            Ok(timestamp) => timestamp,
            Err(_) => {
                losses.warn(
                    index,
                    &format!("unrecognized {label} replaced with import time"),
                );
                Timestamp::now()
            }
        },
    }
}

fn normalized_header(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(any(test, feature = "fuzzing"))]
pub(super) fn import_csv(contents: &str, path: &str) -> Result<Vec<ImportedItem>, String> {
    formats::csv_with_losses(contents, path).map(|(items, _)| items)
}

fn json_text(value: &serde_json::Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

#[cfg(any(test, feature = "fuzzing"))]
pub(super) fn import_json(contents: &str, path: &str) -> Result<Vec<ImportedItem>, String> {
    import_json_with_losses(contents, path).map(|(items, _)| items)
}

/// Read a JSON import: a portable export, or a third-party array or Bitwarden
/// export. The whole document is checked against the import budgets before
/// any item is built, then items are decoded and converted one at a time
/// (`import/json.rs`).
fn import_json_with_losses(
    contents: &str,
    path: &str,
) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
    let outline = json::outline(contents, path)?;
    if outline.format.as_deref() == Some(PORTABLE_FORMAT) {
        return import_portable(&outline, path);
    }
    formats::external(&outline, path)
}

fn import_portable(
    outline: &json::Outline,
    path: &str,
) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
    let invalid = |detail: &str| format!("invalid portable JSON in {path:?}: {detail}");
    match outline.version {
        Some(version) if version == u64::from(PORTABLE_VERSION) => {}
        Some(version) if version <= u64::from(u8::MAX) => {
            return Err(format!(
                "unsupported portable JSON version {version} in {path:?}"
            ));
        }
        _ if outline.has_version => return Err(invalid("invalid version")),
        _ => return Err(invalid("missing field `version`")),
    }
    if !outline.exported_at {
        return Err(invalid("missing or invalid field `exported_at`"));
    }
    if outline.items != Some(true) {
        return Err(invalid("missing or invalid field `items`"));
    }
    let mut items = Vec::new();
    let mut attachment_bytes = 0;
    outline.for_each_item(
        path,
        &|index, error| invalid(&format!("item {index}: {error}")),
        |item: PortableItem| {
            items.push(portable_item(item, path, &mut attachment_bytes)?);
            Ok(())
        },
    )?;
    Ok((
        items,
        ImportLosses {
            source: item_rules::ImportSource::Portable,
            ..Default::default()
        },
    ))
}

/// The exact size standard padded base64 decodes to, or `None` when `encoded`
/// cannot be valid (a length that is not a multiple of four). The decoder
/// still validates every character.
fn decoded_len(encoded: &str) -> Option<usize> {
    if !encoded.len().is_multiple_of(4) {
        return None;
    }
    let padding = encoded
        .bytes()
        .rev()
        .take(2)
        .take_while(|&b| b == b'=')
        .count();
    Some(encoded.len() / 4 * 3 - padding)
}

/// Convert one portable item. `attachment_bytes` totals the attachments read
/// so far, and is checked against the per-vault budget before each one is
/// decoded.
fn portable_item(
    mut item: PortableItem,
    path: &str,
    attachment_bytes: &mut usize,
) -> Result<ImportedItem, String> {
    if item.name.trim().is_empty() {
        return Err(format!("a portable JSON item in {path:?} has no name"));
    }
    if let Some(configuration) = item.totp.as_deref() {
        let (normalized, _) = normalize_totp_configuration(configuration)
            .map_err(|error| format!("invalid TOTP configuration for {:?}: {error}", item.name))?;
        item.totp = Some(normalized.into());
    }
    if let Some(credentials) = &item.duo {
        crate::duo::validate_credentials(credentials).map_err(|e| e.to_string())?;
    }
    if item.attachments.len() > attachments::MAX_ATTACHMENTS_PER_ITEM {
        return Err(format!(
            "invalid attachments for {:?}: too many attachments",
            item.name
        ));
    }
    let attachments = std::mem::take(&mut item.attachments)
        .into_iter()
        .map(|mut attachment| {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let Some(decoded) = decoded_len(attachment.data.expose()) else {
                attachment.data.zeroize();
                return Err(format!("invalid attachment data for {:?}", item.name));
            };
            *attachment_bytes += decoded;
            if *attachment_bytes > attachments::MAX_VAULT_ATTACHMENT_BYTES {
                attachment.data.zeroize();
                return Err(format!(
                    "Imported attachments would exceed the {} MiB per-vault limit",
                    attachments::MAX_VAULT_ATTACHMENT_BYTES / (1024 * 1024)
                ));
            }
            let data = STANDARD
                .decode(attachment.data.expose())
                .map_err(|_| format!("invalid attachment data for {:?}", item.name));
            attachment.data.zeroize();
            Ok(Attachment::inline(
                std::mem::take(&mut attachment.name),
                attachment.added.clone(),
                data?.into(),
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    attachments::check_stored(&attachments)
        .map_err(|error| format!("invalid attachments for {:?}: {error}", item.name))?;
    Ok(ImportedItem {
        portable: true,
        entry: VaultEntry {
            id: 0,
            name: item.name,
            username: item.username,
            password: item.password,
            url: item.url,
            notes: item.notes,
            created: item.created,
            modified: item.modified,
        },
        kind: item.kind,
        additional_urls: item.additional_urls,
        custom_fields: item.custom_fields,
        password_changed: item.password_changed,
        password_history: item.password_history,
        totp: item.totp,
        duo: item.duo,
        tags: item.tags,
        favorite: item.favorite,
        attachments,
    })
}

/// Ties an import to the preview the user reviewed: the same file contents,
/// duplicate policy, history retention (which decides what history is kept)
/// and vault state. Desktop and mobile both check it. An empty vault
/// (including one just created for the import) has no state that could
/// change the plan, so previews of it match any empty vault.
fn review_token(
    vault: &Vault,
    contents: &str,
    conflicts: ConflictPolicy,
    history_limit: usize,
) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("password-manager import review v1");
    hasher.update(blake3::hash(contents.as_bytes()).as_bytes());
    hasher.update(&[conflicts as u8]);
    hasher.update(&(history_limit as u64).to_le_bytes());
    if !vault.data.items.is_empty() {
        hasher.update(&vault.vault_id());
        hasher.update(&vault.data.revision.to_le_bytes());
    }
    hex::encode(&hasher.finalize().as_bytes()[..16])
}

pub(crate) const REVIEW_CHANGED: &str = "Import or vault changed; preview again";

impl Vault {
    /// Imported attachments must fit the vault-wide budget. A portable
    /// replacement swaps the existing item's attachments for the imported ones.
    fn check_imported_attachments(
        &self,
        operations: &[(Option<usize>, ImportedItem)],
    ) -> Result<(), VaultError> {
        let incoming: usize = operations
            .iter()
            .flat_map(|(_, item)| &item.attachments)
            .map(|a| usize::try_from(a.content.size()).unwrap_or(usize::MAX))
            .fold(0, usize::saturating_add);
        if incoming == 0 {
            return Ok(());
        }
        let replaced: usize = operations
            .iter()
            .filter(|(_, item)| item.portable)
            .filter_map(|(id, _)| id.and_then(|id| self.item(id)))
            .map(Item::attachment_bytes)
            .sum();
        if (self.total_attachment_bytes() - replaced).saturating_add(incoming)
            > attachments::MAX_VAULT_ATTACHMENT_BYTES
        {
            return Err(VaultError::InvalidInput(format!(
                "Imported attachments would exceed the {} MiB per-vault limit",
                attachments::MAX_VAULT_ATTACHMENT_BYTES / (1024 * 1024)
            )));
        }
        Ok(())
    }
    fn replace_portable_records(
        &mut self,
        id: usize,
        imported: &mut ImportedItem,
        old_password: Option<SecretString>,
        limit: usize,
    ) -> Result<(), VaultError> {
        let authenticator = imported
            .totp
            .as_ref()
            .map(|s| Authenticator::parse(s))
            .transpose()?;
        let item = self.item_mut(id).unwrap();
        item.attachments = std::mem::take(&mut imported.attachments);
        item.metadata = EntryMetadata {
            kind: imported.kind,
            additional_urls: std::mem::take(&mut imported.additional_urls),
            password_changed: imported.password_changed.take(),
            custom_fields: std::mem::take(&mut imported.custom_fields),
            tags: std::mem::take(&mut imported.tags),
            favorite: imported.favorite,
        };
        item.duo = imported.duo.take().map(|credentials| {
            Box::new(DuoRecord {
                credentials,
                review_key: None,
            })
        });
        item.authenticator = authenticator.map(Box::new);
        item.history = std::mem::take(&mut imported.password_history)
            .into_iter()
            .map(|r| PasswordRevision {
                password: r.password,
                changed: r.changed,
            })
            .collect();
        if let Some(password) = old_password {
            item.history.push(PasswordRevision {
                password,
                changed: Timestamp::now(),
            });
        }
        let excess = item.history.len().saturating_sub(limit);
        item.history.drain(..excess);
        Ok(())
    }
    pub fn import_with_options(
        &mut self,
        path: String,
        conflicts: ConflictPolicy,
        preview: bool,
        review: Option<&str>,
        password_history_limit: usize,
        key_pass: &mut VaultCredentials,
    ) -> Result<ImportReport, VaultError> {
        let metadata = fs::metadata(&path).map_err(|error| {
            VaultError::Persistence(format!("could not open import file {path:?}: {error}"))
        })?;
        if !metadata.is_file() {
            return Err((format!("import path {path:?} is not a regular file")).into());
        }
        if metadata.len() > MAX_IMPORT_BYTES {
            return Err((format!(
                "import file {path:?} exceeds the {} MiB limit",
                MAX_IMPORT_BYTES / (1024 * 1024)
            ))
            .into());
        }
        let file = fs::File::open(&path).map_err(|error| {
            VaultError::Persistence(format!("could not open import file {path:?}: {error}"))
        })?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(metadata.len().min(MAX_IMPORT_BYTES)).unwrap_or_default(),
        ));
        file.take(MAX_IMPORT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                VaultError::Persistence(format!("could not read import file {path:?}: {error}"))
            })?;
        if bytes.len() as u64 > MAX_IMPORT_BYTES {
            bytes.zeroize();
            return Err((format!(
                "import file {path:?} exceeds the {} MiB limit",
                MAX_IMPORT_BYTES / (1024 * 1024)
            ))
            .into());
        }
        let contents = match String::from_utf8(std::mem::take(&mut *bytes)) {
            Ok(contents) => Zeroizing::new(contents),
            Err(error) => {
                let mut bytes = error.into_bytes();
                bytes.zeroize();
                return Err((format!("import file {path:?} is not valid UTF-8")).into());
            }
        };
        self.import_contents(
            &contents,
            conflicts,
            preview,
            review,
            password_history_limit,
            key_pass,
        )
    }
    pub(crate) fn import_contents(
        &mut self,
        contents: &str,
        conflicts: ConflictPolicy,
        preview: bool,
        review: Option<&str>,
        password_history_limit: usize,
        key_pass: &mut VaultCredentials,
    ) -> Result<ImportReport, VaultError> {
        if contents.len() as u64 > MAX_IMPORT_BYTES {
            return Err(VaultError::InvalidInput("Import exceeds size limit".into()));
        }
        let token = review_token(self, contents, conflicts, password_history_limit);
        if !preview && review.is_some_and(|review| review != token) {
            return Err(VaultError::Validation(REVIEW_CHANGED.into()));
        }
        let path = "selected import";
        let trimmed = contents.trim_start();
        let (mut imported, mut losses) = if trimmed.starts_with('{') || trimmed.starts_with('[') {
            import_json_with_losses(contents, path)?
        } else {
            formats::csv_with_losses(contents, path)?
        };
        for (position, item) in imported.iter_mut().enumerate() {
            item_rules::check_imported(item, losses.source).map_err(|error| {
                let source_item = losses
                    .source_positions
                    .get(position)
                    .copied()
                    .unwrap_or(position + 1);
                VaultError::InvalidInput(format!("Source item {source_item}: {error}"))
            })?;
        }
        for (position, item) in imported.iter().enumerate() {
            if item.password_history.len() > password_history_limit {
                losses.warn(losses.source_positions.get(position).copied().unwrap_or(position + 1), "password history exceeds the configured retention limit; oldest revisions will be omitted");
            }
        }
        let mut plan = self.plan_import(imported, conflicts, preview)?;
        self.check_imported_attachments(&plan.operations)?;
        plan.report.unsupported = losses.unsupported;
        plan.report.loss_count = losses.count;
        plan.report.losses = losses.messages;
        if preview {
            plan.report.review = Some(token);
            return Ok(plan.report);
        }
        let affected: HashSet<ItemId> = plan
            .operations
            .iter()
            .filter_map(|(id, _)| *id)
            .map(ItemId::from_public)
            .collect::<Result<_, _>>()?;
        self.transaction(TransactionScope::Items(affected), key_pass, |vault| {
            let changed = !plan.operations.is_empty();
            for (selected, mut imported) in plan.operations {
                let (id, old_password) = if let Some(id) = selected {
                    let item = vault
                        .item_mut(id)
                        .ok_or_else(|| VaultError::Conflict("import target changed".into()))?;
                    let old = (item.entry.password != imported.entry.password)
                        .then(|| item.entry.password.clone());
                    imported.entry.id = id;
                    imported.entry.created = item.entry.created.clone();
                    imported.entry.modified = Timestamp::now();
                    item.entry = std::mem::take(&mut imported.entry);
                    (id, old)
                } else {
                    let id = vault.allocate_entry_id()?;
                    imported.entry.id = id;
                    vault.data.items.insert(
                        ItemId::from_public(id)?,
                        Item::new(
                            std::mem::take(&mut imported.entry),
                            EntryMetadata::default(),
                        ),
                    );
                    (id, None)
                };
                if imported.portable {
                    if old_password.is_some() {
                        imported.password_changed = Some(Timestamp::now());
                    }
                    vault.replace_portable_records(
                        id,
                        &mut imported,
                        old_password,
                        password_history_limit,
                    )?;
                } else {
                    // External provider import data is also complete item data. Preserve
                    // existing metadata on a replacement only when the source omits it.
                    let item = vault.item_mut(id).unwrap();
                    item.metadata.kind = imported.kind;
                    if !imported.additional_urls.is_empty() {
                        item.metadata.additional_urls =
                            std::mem::take(&mut imported.additional_urls);
                    }
                    if !imported.custom_fields.is_empty() {
                        item.metadata.custom_fields = std::mem::take(&mut imported.custom_fields);
                    }
                    for tag in std::mem::take(&mut imported.tags) {
                        if !item.metadata.has_tag(&tag) {
                            item.metadata.tags.push(tag);
                        }
                    }
                    item.metadata.favorite |= imported.favorite;
                    if let Some(config) = imported.totp.take() {
                        item.authenticator = Some(Box::new(Authenticator::parse(&config)?));
                    }
                    if let Some(credentials) = imported.duo.take() {
                        item.duo = Some(Box::new(DuoRecord {
                            credentials,
                            review_key: None,
                        }));
                    }
                    if let Some(password) = old_password {
                        item.metadata.password_changed = Some(Timestamp::now());
                        vault.push_password_history_with_limit(
                            id,
                            password,
                            password_history_limit,
                        );
                    }
                }
            }
            Ok((changed, plan.report))
        })
    }
    /// Plan using only names, usernames and URLs. Previews never copy live secrets
    /// or mutate the vault, and use exactly the same conflict decisions as imports.
    fn plan_import(
        &self,
        imported: Vec<ImportedItem>,
        conflicts: ConflictPolicy,
        preview: bool,
    ) -> Result<ImportPlan, VaultError> {
        let mut report = ImportReport {
            total: imported.len(),
            preview,
            ..Default::default()
        };
        // The same duplicate rule as creating an item (`item_rules::identity`).
        let mut duplicates = HashMap::new();
        for entry in self.active_entries() {
            duplicates
                .entry(item_rules::identity(entry))
                .or_insert(entry.id);
        }
        let mut operations = Vec::new();
        let mut next_suffix = HashMap::new();
        let mut next_index = self.next_entry_id()?;
        for mut item in imported {
            let duplicate = duplicates.get(&item_rules::identity(&item.entry)).copied();
            match (duplicate, conflicts) {
                (Some(_), ConflictPolicy::Skip) => {
                    report.skipped += 1;
                    continue;
                }
                (Some(index), ConflictPolicy::Replace) => {
                    report.replaced += 1;
                    operations.push((Some(index), item));
                    continue;
                }
                (Some(_), ConflictPolicy::KeepBoth) => {
                    report.renamed += 1;
                    let base = item.entry.name.clone();
                    let suffix = next_suffix
                        .entry((base.clone(), item.entry.username.clone()))
                        .or_insert(1usize);
                    loop {
                        item.entry.name = if *suffix == 1 {
                            format!("{base} (imported)")
                        } else {
                            format!("{base} (imported {suffix})")
                        };
                        *suffix += 1;
                        if !duplicates.contains_key(&item_rules::identity(&item.entry)) {
                            break;
                        }
                    }
                }
                (None, _) => {}
            }
            report.added += 1;
            duplicates.insert(item_rules::identity(&item.entry), next_index);
            next_index = next_index
                .checked_add(1)
                .ok_or_else(|| VaultError::InvalidInput("item ID space exhausted".into()))?;
            operations.push((None, item));
        }
        Ok(ImportPlan { operations, report })
    }
}

struct ImportPlan {
    operations: Vec<(Option<usize>, ImportedItem)>,
    report: ImportReport,
}
