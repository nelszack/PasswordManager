//! Item shape and passkey rules shared by every client (CLI, desktop, browser,
//! and mobile). Adapters may pre-validate for better messages, but the vault
//! is the authority.
use super::*;

pub const MAX_NAME_BYTES: usize = 4096;
pub const MAX_URLS: usize = 128;
pub const MAX_URL_BYTES: usize = 8192;
pub const MAX_CUSTOM_FIELDS: usize = 128;
pub const MAX_FIELD_NAME_BYTES: usize = 128;
pub const MAX_FIELD_VALUE_BYTES: usize = 1024 * 1024;
pub const MAX_TAGS: usize = 32;
pub const MAX_TAG_BYTES: usize = 64;

/// What makes two active items duplicates: the same name, username and
/// primary website. Create, edit, import and restoring from trash all use this
/// one rule; a blank username or website counts as none.
pub(super) type Identity = (String, Option<String>, Option<String>);

pub(super) fn identity(entry: &VaultEntry) -> Identity {
    identity_of(&entry.name, entry.username.as_deref(), entry.url.as_deref())
}

pub(super) fn identity_of(name: &str, username: Option<&str>, url: Option<&str>) -> Identity {
    (
        name.to_owned(),
        present(username).map(str::to_owned),
        present(url).map(str::to_owned),
    )
}

fn present(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

impl Vault {
    /// Another active item with this identity, ignoring item `except`.
    pub(super) fn duplicate_of(&self, wanted: &Identity, except: Option<usize>) -> Option<usize> {
        self.active_entries()
            .find(|other| {
                Some(other.id) != except
                    && other.name == wanted.0
                    && present(other.username.as_deref()) == wanted.1.as_deref()
                    && present(other.url.as_deref()) == wanted.2.as_deref()
            })
            .map(|other| other.id)
    }
}

pub(super) const DUPLICATE: &str = "Another item has the same name, username and website";

/// Trims tags, drops case-insensitive duplicates (keeping the first spelling),
/// and rejects empty, oversized, or comma/control-containing labels. Commas are
/// reserved so every client can accept a comma-separated tag list.
pub(super) fn normalize_tags(tags: &mut Vec<String>) -> Result<(), VaultError> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(tags.len());
    for tag in tags.drain(..) {
        let tag = tag.split_whitespace().collect::<Vec<_>>().join(" ");
        if tag.is_empty() || tag.len() > MAX_TAG_BYTES {
            return Err(invalid(format!("Tags must be 1 to {MAX_TAG_BYTES} bytes")));
        }
        if tag.contains(',') || tag.chars().any(char::is_control) {
            return Err(invalid("Tags cannot contain commas or control characters"));
        }
        if seen.insert(tag.to_lowercase()) {
            normalized.push(tag);
        }
    }
    *tags = normalized;
    Ok(())
}

/// Passkey private keys live in this reserved custom field. Only the passkey
/// workflow may create it; ordinary edits, reveals, and copies never touch it.
pub(crate) fn is_reserved_field(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case(crate::passkey::FIELD)
}

impl Item {
    /// The passkey record itself, stored under the exact reserved name.
    pub(crate) fn passkey_field(&self) -> Option<&CustomField> {
        self.metadata
            .custom_fields
            .iter()
            .find(|f| f.name == crate::passkey::FIELD)
    }
    /// Whether ordinary edits must leave this item alone. Any spelling of the
    /// reserved name counts, because every such field is hidden from views
    /// and would be silently dropped by an edit that replaces fields.
    pub(crate) fn is_passkey(&self) -> bool {
        self.metadata
            .custom_fields
            .iter()
            .any(|f| is_reserved_field(&f.name))
    }
}

fn invalid(message: impl Into<String>) -> VaultError {
    VaultError::InvalidInput(message.into())
}

pub(super) fn check_name(name: &str) -> Result<(), VaultError> {
    if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(invalid(format!(
            "Name is required (maximum {MAX_NAME_BYTES} bytes)"
        )));
    }
    Ok(())
}

pub(super) fn check_url(url: &str) -> Result<(), VaultError> {
    if url.len() > MAX_URL_BYTES {
        return Err(invalid(format!(
            "Websites are limited to {MAX_URL_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Trims names and rejects empty, oversized, or reserved fields supplied by a
/// user. Uniqueness is checked against the resulting item.
pub(super) fn normalize_new_fields(fields: &mut [CustomField]) -> Result<(), VaultError> {
    fields.iter_mut().try_for_each(normalize_field)
}

fn normalize_field(field: &mut CustomField) -> Result<(), VaultError> {
    let trimmed = field.name.trim();
    if trimmed.len() != field.name.len() {
        field.name = trimmed.to_owned();
    }
    if field.name.is_empty() || field.name.len() > MAX_FIELD_NAME_BYTES {
        return Err(invalid(format!(
            "Custom field names must be 1 to {MAX_FIELD_NAME_BYTES} bytes"
        )));
    }
    if field.value.len() > MAX_FIELD_VALUE_BYTES {
        return Err(invalid("Custom field values are limited to 1 MiB"));
    }
    if is_reserved_field(&field.name) {
        return Err(invalid(format!(
            "`{}` is reserved for passkeys",
            crate::passkey::FIELD
        )));
    }
    Ok(())
}

/// Where imported records came from. Only this application's portable JSON
/// may carry passkey records, under the exact reserved field name; another
/// manager's export cannot create one.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum ImportSource {
    #[default]
    External,
    Portable,
}

/// The same item rules as create and edit, applied to imported data so an
/// import cannot produce an item no client could have saved. Items already
/// in a vault are not re-checked: older records stay editable as before.
pub(super) fn check_imported(
    item: &mut ImportedItem,
    source: ImportSource,
) -> Result<(), VaultError> {
    check_name(&item.entry.name)?;
    let urls = item.entry.url.iter().chain(&item.additional_urls);
    urls.clone().try_for_each(|url| check_url(url))?;
    if urls.count() > MAX_URLS {
        return Err(invalid(format!("Items are limited to {MAX_URLS} websites")));
    }
    let mut names = HashSet::new();
    for field in &mut item.custom_fields {
        if source == ImportSource::Portable && field.name == crate::passkey::FIELD {
            // A passkey record exported by this application.
        } else {
            normalize_field(field)?;
        }
        if !names.insert(field.name.to_lowercase()) {
            return Err(invalid("Custom field names must be unique"));
        }
    }
    if item.custom_fields.len() > MAX_CUSTOM_FIELDS {
        return Err(invalid(format!(
            "Items are limited to {MAX_CUSTOM_FIELDS} custom fields"
        )));
    }
    normalize_tags(&mut item.tags)?;
    if item.tags.len() > MAX_TAGS {
        return Err(invalid(format!("Items are limited to {MAX_TAGS} tags")));
    }
    Ok(())
}

/// The parts of an item that count and uniqueness limits look at.
#[derive(Clone, Copy)]
pub(super) struct Shape {
    tags: usize,
    urls: usize,
    fields: usize,
    duplicate_fields: bool,
}

impl Shape {
    pub(super) fn of(item: &Item) -> Self {
        let mut names = HashSet::new();
        Self {
            tags: item.metadata.tags.len(),
            urls: item.urls().count(),
            fields: item.metadata.custom_fields.len(),
            duplicate_fields: !item
                .metadata
                .custom_fields
                .iter()
                .all(|f| names.insert(f.name.to_lowercase())),
        }
    }
}

/// Count and uniqueness limits for a complete item. `before` is the item's
/// shape prior to an edit, so records imported before these limits stay
/// editable as long as an edit does not make them larger.
pub(super) fn check_item_limits(item: &Item, before: Option<Shape>) -> Result<(), VaultError> {
    let after = Shape::of(item);
    if after.tags > MAX_TAGS && before.is_none_or(|b| after.tags > b.tags) {
        return Err(invalid(format!("Items are limited to {MAX_TAGS} tags")));
    }
    if after.urls > MAX_URLS && before.is_none_or(|b| after.urls > b.urls) {
        return Err(invalid(format!("Items are limited to {MAX_URLS} websites")));
    }
    if after.fields > MAX_CUSTOM_FIELDS && before.is_none_or(|b| after.fields > b.fields) {
        return Err(invalid(format!(
            "Items are limited to {MAX_CUSTOM_FIELDS} custom fields"
        )));
    }
    if after.duplicate_fields && before.is_none_or(|b| !b.duplicate_fields) {
        return Err(invalid("Custom field names must be unique"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, value: &str) -> CustomField {
        CustomField {
            name: name.into(),
            value: value.into(),
            secret: true,
        }
    }

    fn entry(name: &str, fields: Vec<CustomField>) -> TypedEntry {
        TypedEntry {
            entry: PasswordEntry {
                name: name.into(),
                username: Some("synthetic-user".into()),
                password: "".into(),
                url: Some("https://example.com".into()),
                notes: None,
                copy: false,
            },
            kind: ItemKind::Login,
            additional_urls: vec![],
            custom_fields: fields,
            tags: vec![],
            favorite: false,
        }
    }

    fn edit(id: usize) -> TypedUpdate {
        TypedUpdate::from(EntryUpdate {
            target: Target::Id(id),
            update: EntryChanges::default(),
            password: None,
        })
    }

    #[test]
    fn every_client_gets_the_same_item_shape_limits() {
        let mut vault = Vault::memory();
        let mut key = VaultCredentials::default();
        let oversized_name = "x".repeat(MAX_NAME_BYTES + 1);
        let long_field = "x".repeat(MAX_FIELD_NAME_BYTES + 1);
        for (label, request) in [
            ("blank name", entry("  ", vec![])),
            ("oversized name", entry(&oversized_name, vec![])),
            ("blank field", entry("Item", vec![field(" ", "v")])),
            (
                "long field name",
                entry("Item", vec![field(&long_field, "v")]),
            ),
            (
                "duplicate fields",
                entry("Item", vec![field("Token", "a"), field("token ", "b")]),
            ),
            (
                "too many fields",
                entry(
                    "Item",
                    (0..=MAX_CUSTOM_FIELDS)
                        .map(|i| field(&format!("f{i}"), "v"))
                        .collect(),
                ),
            ),
        ] {
            assert!(vault.add_typed_entry(request, &mut key).is_err(), "{label}");
        }
        let mut too_many_urls = entry("Item", vec![]);
        too_many_urls.additional_urls = (0..MAX_URLS)
            .map(|i| format!("https://{i}.example.com"))
            .collect();
        assert!(vault.add_typed_entry(too_many_urls, &mut key).is_err());
        assert_eq!(vault.active_items().count(), 0);

        assert!(
            vault
                .add_typed_entry(entry("Item", vec![field(" Token ", "v")]), &mut key)
                .unwrap()
        );
        let detail = vault.management_item(1, false).unwrap();
        assert_eq!(detail.fields[0].name, "Token");
        let mut rename = edit(1);
        rename.entry.update.name = Some(" ".into());
        assert!(
            vault
                .update_typed_entry_with_limit(rename, &mut key, 10)
                .is_err()
        );
        let mut duplicate = edit(1);
        duplicate.set_fields = vec![field("other", "a"), field("OTHER", "b")];
        // Fields with matching names replace each other rather than duplicating.
        assert!(
            vault
                .update_typed_entry_with_limit(duplicate, &mut key, 10)
                .unwrap()
        );
        assert_eq!(vault.management_item(1, false).unwrap().fields.len(), 2);
    }

    #[test]
    fn passkey_records_stay_hidden_and_read_only_outside_the_passkey_workflow() {
        let mut vault = Vault::memory();
        let mut key = VaultCredentials::default();
        let reserved = crate::passkey::FIELD;
        for name in [
            reserved.to_owned(),
            format!(" {} ", reserved.to_uppercase()),
        ] {
            assert!(
                vault
                    .add_typed_entry(entry("Forged", vec![field(&name, "key")]), &mut key)
                    .is_err(),
                "{name}"
            );
        }
        assert!(
            vault
                .add_passkey_entry(entry("Missing", vec![]), &mut key)
                .is_err()
        );
        assert!(
            vault
                .add_passkey_entry(
                    entry("Passkey", vec![field(reserved, "private-key-material")]),
                    &mut key,
                )
                .unwrap()
        );
        assert!(
            vault
                .add_typed_entry(entry("Ordinary", vec![]), &mut key)
                .unwrap()
        );

        let detail = vault.management_item(1, true).unwrap();
        assert!(detail.is_passkey);
        assert!(detail.fields.is_empty());
        assert!(
            !serde_json::to_string(&detail)
                .unwrap()
                .contains("private-key")
        );
        assert!(!vault.management_item(2, true).unwrap().is_passkey);
        assert!(vault.get_custom_field(&Target::Id(1), reserved).is_err());

        let before = vault.clone();
        let mut rename = edit(1);
        rename.entry.update.name = Some("Renamed".into());
        let mut strip = edit(1);
        strip.clear_fields = true;
        let mut forge = edit(2);
        forge.set_fields = vec![field(reserved, "key")];
        for (label, change) in [("rename", rename), ("strip", strip), ("forge", forge)] {
            assert!(
                vault
                    .update_typed_entry_with_limit(change, &mut key, 10)
                    .is_err(),
                "{label}"
            );
        }
        assert_eq!(vault, before);
        // The record itself can still be trashed like any other item.
        assert!(vault.delete_entry(Target::Id(1), &mut key).unwrap());
    }

    #[test]
    fn any_spelling_of_the_reserved_field_keeps_an_imported_item_read_only() {
        let mut vault = Vault::memory();
        let mut key = VaultCredentials::default();
        assert!(
            vault
                .add_typed_entry(entry("Imported", vec![]), &mut key)
                .unwrap()
        );
        // Imports before the shared rules could carry a variant name.
        let variant = format!(" {} ", crate::passkey::FIELD.to_uppercase());
        vault.item_mut(1).unwrap().metadata.custom_fields = vec![field(&variant, "key")];
        assert!(vault.management_item(1, true).unwrap().fields.is_empty());
        let mut strip = edit(1);
        strip.clear_fields = true;
        assert!(
            vault
                .update_typed_entry_with_limit(strip, &mut key, 10)
                .is_err(),
            "a hidden field must not be dropped by an edit"
        );
        assert_eq!(vault.item(1).unwrap().metadata.custom_fields.len(), 1);
    }

    #[test]
    fn imports_follow_the_same_item_rules_as_edits() {
        let imported = |name: &str, fields: Vec<CustomField>| {
            let mut item = ImportedItem::login(VaultEntry {
                id: 0,
                name: name.into(),
                username: Some("synthetic-user".into()),
                password: "".into(),
                url: Some("https://example.com".into()),
                notes: None,
                created: Timestamp::now(),
                modified: Timestamp::now(),
            });
            item.custom_fields = fields;
            item
        };
        use ImportSource::*;
        let reserved = crate::passkey::FIELD;
        let mut ok = imported("Item", vec![field(" Token ", "v")]);
        check_imported(&mut ok, External).unwrap();
        assert_eq!(ok.custom_fields[0].name, "Token");
        for (label, mut item, source) in [
            ("blank name", imported(" ", vec![]), Portable),
            (
                "oversized name",
                imported(&"x".repeat(MAX_NAME_BYTES + 1), vec![]),
                External,
            ),
            (
                "external passkey",
                imported("Item", vec![field(reserved, "k")]),
                External,
            ),
            (
                "variant passkey spelling",
                imported("Item", vec![field(&reserved.to_uppercase(), "k")]),
                Portable,
            ),
            (
                "duplicate fields",
                imported("Item", vec![field("a", "1"), field("A", "2")]),
                Portable,
            ),
        ] {
            assert!(check_imported(&mut item, source).is_err(), "{label}");
        }
        let mut long_url = imported("Item", vec![]);
        long_url.entry.url = Some("x".repeat(MAX_URL_BYTES + 1));
        assert!(check_imported(&mut long_url, Portable).is_err());
        // This application's own portable export may carry passkey records.
        let mut passkey = imported("Passkey", vec![field(reserved, "k")]);
        check_imported(&mut passkey, Portable).unwrap();
    }

    #[test]
    fn records_above_current_limits_remain_editable_without_growing() {
        let mut vault = Vault::memory();
        let mut key = VaultCredentials::default();
        assert!(
            vault
                .add_typed_entry(entry("Legacy", vec![]), &mut key)
                .unwrap()
        );
        // Simulate an older import that predates the field limit.
        vault.item_mut(1).unwrap().metadata.custom_fields = (0..=MAX_CUSTOM_FIELDS)
            .map(|i| field(&format!("f{i}"), "v"))
            .collect();
        let mut rename = edit(1);
        rename.entry.update.name = Some("Renamed".into());
        assert!(
            vault
                .update_typed_entry_with_limit(rename, &mut key, 10)
                .unwrap()
        );
        let mut grow = edit(1);
        grow.set_fields = vec![field("extra", "v")];
        assert!(
            vault
                .update_typed_entry_with_limit(grow, &mut key, 10)
                .is_err()
        );
        let mut shrink = edit(1);
        shrink.remove_fields = vec!["f0".into()];
        assert!(
            vault
                .update_typed_entry_with_limit(shrink, &mut key, 10)
                .unwrap()
        );
    }
}

#[cfg(test)]
mod borrowed_identity_tests {
    use super::*;

    #[test]
    fn borrowed_duplicates_match_owned_identities_for_blanks_whitespace_and_exclusions() {
        for username in [None, Some(""), Some(" "), Some(" user "), Some("User")] {
            for url in [
                None,
                Some(""),
                Some("\t"),
                Some(" https://example.invalid "),
            ] {
                let mut vault = Vault::from_entries(
                    vec![VaultEntry {
                        id: 1,
                        name: " Exact name ".into(),
                        username: username.map(str::to_owned),
                        url: url.map(str::to_owned),
                        ..Default::default()
                    }],
                    None,
                );
                for wanted_name in [" Exact name ", "Exact name", "exact name"] {
                    for wanted_username in [None, Some(""), Some("user"), Some("User")] {
                        let wanted = identity_of(
                            wanted_name,
                            wanted_username,
                            Some("https://example.invalid"),
                        );
                        for except in [None, Some(1), Some(2)] {
                            let expected = vault
                                .active_entries()
                                .find(|entry| Some(entry.id) != except && identity(entry) == wanted)
                                .map(|entry| entry.id);
                            assert_eq!(vault.duplicate_of(&wanted, except), expected);
                        }
                    }
                }
                let wanted = identity(&vault.item(1).unwrap().entry);
                vault.item_mut(1).unwrap().lifecycle = Lifecycle::Trashed {
                    deleted_at: Timestamp::now(),
                };
                assert_eq!(vault.duplicate_of(&wanted, None), None);
            }
        }
    }
}
