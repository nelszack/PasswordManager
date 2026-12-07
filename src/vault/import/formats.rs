use super::*;
use serde_json::Value;

// Typed fast path for plain login exports (generic arrays and unencrypted
// Bitwarden JSON). It decodes straight into secret-owning strings instead of
// a `Value` tree. Its accepted subset is deliberately narrow: every property
// it does not model exactly, any non-null value where the reference decoder
// would report a loss, and any type mismatch makes it decline (`Ok(None)`),
// so `external_json` remains the single definition of the semantics.
// `deny_unknown_fields` is essential: the fast path must never discard extras.

/// Accepts only `null`, so a present-but-empty property cannot hide data.
#[derive(Default)]
struct Null;
impl<'de> Deserialize<'de> for Null {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Option::<serde::de::IgnoredAny>::deserialize(deserializer)? {
            None => Ok(Null),
            Some(_) => Err(serde::de::Error::custom("value needs the full decoder")),
        }
    }
}
/// Accepts only `null` or `[]`.
#[derive(Default)]
struct Empty;
impl<'de> Deserialize<'de> for Empty {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Option::<Vec<serde::de::IgnoredAny>>::deserialize(deserializer)? {
            Some(values) if !values.is_empty() => {
                Err(serde::de::Error::custom("value needs the full decoder"))
            }
            _ => Ok(Empty),
        }
    }
}
/// Distinguishes an explicit `null` (`Some(None)`) from an absent property.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SimpleLogin {
    username: Option<SecretString>,
    password: Option<SecretString>,
    totp: Option<SecretString>,
    uris: Option<Vec<SimpleUri>>,
    #[serde(rename = "passwordRevisionDate")]
    password_revision_date: Option<SecretString>,
    #[serde(default, rename = "fido2Credentials")]
    _fido2_credentials: Empty,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimpleUri {
    uri: Option<SecretString>,
    #[serde(default, rename = "match")]
    _policy: Null,
}
/// A Bitwarden numeric type or a generic kind name; which one is valid
/// depends on the export shape and is checked after decoding.
enum SimpleKind {
    Number(u64),
    Name(ItemKind),
}
impl<'de> Deserialize<'de> for SimpleKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KindVisitor;
        impl serde::de::Visitor<'_> for KindVisitor {
            type Value = SimpleKind;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an item type")
            }
            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(SimpleKind::Number(value))
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                ItemKind::deserialize(serde::de::value::StrDeserializer::<E>::new(value))
                    .map(SimpleKind::Name)
            }
        }
        deserializer.deserialize_any(KindVisitor)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimpleItem {
    #[serde(default, rename = "type", deserialize_with = "present")]
    item_type: Option<Option<SimpleKind>>,
    #[serde(default, deserialize_with = "present")]
    kind: Option<Option<SimpleKind>>,
    // Known to the reference decoder and never used.
    #[serde(default, rename = "id")]
    _id: Option<serde::de::IgnoredAny>,
    name: Option<SecretString>,
    title: Option<SecretString>,
    username: Option<SecretString>,
    password: Option<SecretString>,
    url: Option<SecretString>,
    website: Option<SecretString>,
    notes: Option<SecretString>,
    note: Option<SecretString>,
    created: Option<SecretString>,
    modified: Option<SecretString>,
    #[serde(rename = "creationDate")]
    creation_date: Option<SecretString>,
    #[serde(rename = "revisionDate")]
    revision_date: Option<SecretString>,
    login: Option<SimpleLogin>,
    additional_urls: Option<Vec<SecretString>>,
    totp: Option<SecretString>,
    password_changed: Option<SecretString>,
    tags: Option<Vec<SecretString>>,
    favorite: Option<bool>,
    reprompt: Option<u64>,
    // Properties whose non-null values carry data or report a loss.
    #[serde(default, rename = "folderId")]
    _folder: Null,
    #[serde(default, rename = "organizationId")]
    _organization: Null,
    #[serde(default, rename = "collectionIds")]
    _collections: Empty,
    #[serde(default)]
    _attachments: Empty,
    #[serde(default, rename = "passwordHistory")]
    _history: Null,
    #[serde(default, rename = "password_history")]
    _history_records: Null,
    #[serde(default)]
    _fields: Null,
    #[serde(default, rename = "custom_fields")]
    _custom_fields: Null,
    #[serde(default)]
    _card: Null,
    #[serde(default)]
    _identity: Null,
    #[serde(default, rename = "sshKey")]
    _ssh_key: Null,
    #[serde(default, rename = "secureNote")]
    _secure_note: Null,
}
struct SimpleRoot {
    bitwarden: bool,
    encrypted: bool,
    items: Vec<SimpleItem>,
}
impl<'de> Deserialize<'de> for SimpleRoot {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RootVisitor;
        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = SimpleRoot;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("external login JSON")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(SimpleRoot {
                    bitwarden: false,
                    encrypted: false,
                    items,
                })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut items = None;
                let mut encrypted = None;
                let mut protected = None;
                let mut folders = None;
                while let Some(key) = map.next_key::<SecretString>()? {
                    match key.expose() {
                        "items" if items.is_none() => items = Some(map.next_value()?),
                        "encrypted" if encrypted.is_none() => {
                            encrypted = Some(map.next_value::<Option<bool>>()?)
                        }
                        "passwordProtected" if protected.is_none() => {
                            protected = Some(map.next_value::<Option<bool>>()?)
                        }
                        // Only consulted through an item's folderId, which
                        // this path requires to be null.
                        "folders" if folders.is_none() => {
                            folders = Some(map.next_value::<serde::de::IgnoredAny>()?)
                        }
                        _ => {
                            return Err(serde::de::Error::custom(
                                "rich or duplicate export property",
                            ));
                        }
                    }
                }
                Ok(SimpleRoot {
                    bitwarden: true,
                    encrypted: encrypted.flatten() == Some(true)
                        || protected.flatten() == Some(true),
                    items: items.ok_or_else(|| serde::de::Error::missing_field("items"))?,
                })
            }
        }
        deserializer.deserialize_any(RootVisitor)
    }
}
fn simple_text(first: Option<SecretString>, second: Option<SecretString>) -> Option<String> {
    first
        .or(second)
        .map(|text| text.expose().trim().to_owned())
        .filter(|text| !text.is_empty())
}
/// The typed decoder for plain login exports, or `Ok(None)` when the input
/// needs `external_json`. Results match `external_json` on what it accepts.
pub(super) fn simple_json(
    contents: &str,
    path: &str,
) -> Result<Option<(Vec<ImportedItem>, ImportLosses)>, String> {
    let Ok(root) = serde_json::from_str::<SimpleRoot>(contents) else {
        return Ok(None);
    };
    if root.encrypted {
        return Err(
            "encrypted Bitwarden exports are unsupported; export unencrypted JSON first".into(),
        );
    }
    if root.items.len() > MAX_IMPORT_ITEMS {
        return Err(format!(
            "import contains more than the {MAX_IMPORT_ITEMS} item limit"
        ));
    }
    let mut items = Vec::with_capacity(root.items.len());
    let mut losses = ImportLosses::default();
    for (position, value) in root.items.into_iter().enumerate() {
        let index = position + 1;
        let typed = value.item_type.is_some() || value.kind.is_some();
        if root.bitwarden {
            // Bitwarden reads only the numeric `type`; 1 is a login.
            match value.item_type {
                Some(Some(SimpleKind::Number(1))) => {}
                None | Some(None) => {
                    losses.unsupported += 1;
                    losses.warn(index, "unsupported item type; item was not imported");
                    continue;
                }
                Some(Some(_)) => return Ok(None),
            }
        } else {
            match value.item_type.or(value.kind) {
                None | Some(Some(SimpleKind::Name(ItemKind::Login))) => {}
                Some(_) => return Ok(None),
            }
        }
        let login = value.login.unwrap_or_default();
        let mut urls = Vec::new();
        if let Some(url) = simple_text(value.url, value.website) {
            urls.push(url);
        }
        for uri in login.uris.into_iter().flatten() {
            if let Some(url) = simple_text(uri.uri, None) {
                urls.push(url);
            }
        }
        urls.extend(
            value
                .additional_urls
                .into_iter()
                .flatten()
                .map(SecretString::expose_owned),
        );
        let mut seen = HashSet::new();
        urls.retain(|url| seen.insert(url.clone()));
        let name = simple_text(value.name, value.title)
            .or_else(|| urls.first().cloned())
            .ok_or_else(|| format!("source item {index} in {path:?} has no name or URL"))?;
        let password = login
            .password
            .or(value.password)
            .or_else(|| root.bitwarden.then(SecretString::default))
            .ok_or_else(|| format!("source item {index} in {path:?} has no password"))?;
        let mut item = ImportedItem::login(VaultEntry {
            id: 0,
            name,
            password,
            username: login
                .username
                .or(value.username)
                .map(SecretString::expose_owned),
            url: urls.first().cloned(),
            notes: value.notes.or(value.note),
            created: imported_timestamp(
                simple_text(value.created, value.creation_date),
                index,
                "creation timestamp",
                &mut losses,
            ),
            modified: imported_timestamp(
                simple_text(value.modified, value.revision_date),
                index,
                "modification timestamp",
                &mut losses,
            ),
        });
        item.kind = ItemKind::Login;
        item.additional_urls = urls.into_iter().skip(1).collect();
        item.password_changed =
            value
                .password_changed
                .or(login.password_revision_date)
                .map(|value| {
                    imported_timestamp(
                        Some(value.expose_owned()),
                        index,
                        "password change timestamp",
                        &mut losses,
                    )
                });
        totp(
            &mut item,
            login.totp.or(value.totp).map(SecretString::expose_owned),
            index,
            &mut losses,
        );
        item.favorite = value.favorite == Some(true);
        for tag in value.tags.into_iter().flatten() {
            item.add_tag(tag.expose());
        }
        if value.reprompt.is_some_and(|reprompt| reprompt != 0) {
            losses.warn(index, "per-item master-password reprompt policy omitted");
        }
        item.portable = root.bitwarden
            || typed
            || !item.additional_urls.is_empty()
            || !item.custom_fields.is_empty()
            || item.password_changed.is_some()
            || item.totp.is_some();
        losses.source_positions.push(index);
        items.push(item);
    }
    if items.is_empty() && losses.unsupported == 0 {
        return Err(format!("no supported entries were found in {path:?}"));
    }
    Ok(Some((items, losses)))
}

fn raw(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn unknown_properties(value: &Value, known: &[&str]) -> serde_json::Map<String, Value> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
        .filter(|(key, value)| !known.contains(&key.as_str()) && !value.is_null())
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

fn field(item: &mut ImportedItem, name: &str, value: Option<String>, secret: bool) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        item.custom_fields.push(CustomField {
            name: name.into(),
            value: value.into(),
            secret,
        });
    }
}

fn totp(item: &mut ImportedItem, value: Option<String>, index: usize, losses: &mut ImportLosses) {
    if let Some(value) = value.filter(|value| !value.trim().is_empty()) {
        match normalize_totp_configuration(&value) {
            Ok((normalized, _)) => item.totp = Some(normalized.into()),
            Err(_) => {
                // Retain unsupported providers (for example Steam) as a secret
                // field. Never echo the seed or parser error into the report.
                field(item, "imported authenticator", Some(value), true);
                losses.warn(
                    index,
                    "authenticator configuration retained as a secret field; code generation is \
                     unavailable",
                );
            }
        }
    }
}

pub(super) fn external_json(
    root: Value,
    path: &str,
) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
    let root = SensitiveJson(root);
    if root.get("encrypted").and_then(Value::as_bool) == Some(true)
        || root.get("passwordProtected").and_then(Value::as_bool) == Some(true)
    {
        return Err(
            "encrypted Bitwarden exports are unsupported; export unencrypted JSON first".into(),
        );
    }
    let bitwarden = root.get("items").is_some();
    let values = root
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| root.as_array())
        .ok_or_else(|| {
            "JSON import must be an array or a Bitwarden object with items".to_string()
        })?;
    if values.len() > MAX_IMPORT_ITEMS {
        return Err(format!(
            "import contains more than the {MAX_IMPORT_ITEMS} item limit"
        ));
    }
    let folders: HashMap<_, _> = root
        .get("folders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|folder| Some((folder.get("id")?.as_str()?, folder.get("name")?.as_str()?)))
        .collect();
    let mut items = Vec::new();
    let mut losses = ImportLosses::default();
    for (position, value) in values.iter().enumerate() {
        let index = position + 1;
        let kind = if bitwarden {
            match value.get("type").and_then(Value::as_u64) {
                Some(1) => ItemKind::Login,
                Some(2) => ItemKind::SecureNote,
                Some(3) => ItemKind::PaymentCard,
                Some(4) => ItemKind::Identity,
                Some(5) => ItemKind::SshKey,
                _ => {
                    losses.unsupported += 1;
                    losses.warn(index, "unsupported item type; item was not imported");
                    continue;
                }
            }
        } else {
            match value.get("type").or_else(|| value.get("kind")) {
                None => ItemKind::Login,
                Some(kind) => match serde_json::from_value::<ItemKind>(kind.clone()) {
                    Ok(kind) => kind,
                    Err(_) => {
                        losses.unsupported += 1;
                        losses.warn(index, "unsupported item type; item was not imported");
                        continue;
                    }
                },
            }
        };
        let login = value
            .get("login")
            .filter(|login| login.is_object())
            .unwrap_or(value);
        let mut urls = Vec::new();
        if let Some(url) = json_text(value, &["url", "website"]) {
            urls.push(url);
        }
        for uri in login
            .get("uris")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(url) = json_text(uri, &["uri"]) {
                urls.push(url);
            }
            if uri.get("match").is_some_and(|m| !m.is_null()) {
                losses.warn(
                    index,
                    "URL match policy omitted; imported URLs use this application's origin \
                     matching",
                );
            }
        }
        for url in value
            .get("additional_urls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(url) = url.as_str() {
                urls.push(url.to_owned());
            }
        }
        let mut seen = HashSet::new();
        urls.retain(|url| seen.insert(url.clone()));
        let name = json_text(value, &["name", "title"])
            .or_else(|| urls.first().cloned())
            .ok_or_else(|| format!("source item {index} in {path:?} has no name or URL"))?;
        let password = match kind {
            ItemKind::Login => raw(login, "password")
                .or_else(|| raw(value, "password"))
                .or_else(|| bitwarden.then(String::new))
                .ok_or_else(|| format!("source item {index} in {path:?} has no password"))?,
            ItemKind::SecureNote => raw(value, "password")
                .or_else(|| raw(value, "notes"))
                .or_else(|| raw(value, "note"))
                .unwrap_or_default(),
            ItemKind::PaymentCard => raw(value.get("card").unwrap_or(value), "number")
                .or_else(|| raw(value, "password"))
                .unwrap_or_default(),
            ItemKind::SshKey => raw(value.get("sshKey").unwrap_or(value), "privateKey")
                .or_else(|| raw(value, "password"))
                .unwrap_or_default(),
            _ => raw(value, "password").unwrap_or_default(),
        };
        let mut item = ImportedItem::login(VaultEntry {
            id: 0,
            name,
            username: raw(login, "username")
                .or_else(|| raw(login, "login"))
                .or_else(|| raw(value, "username")),
            password: password.into(),
            url: urls.first().cloned(),
            notes: raw(value, "notes")
                .or_else(|| raw(value, "note"))
                .map(Into::into),
            created: imported_timestamp(
                json_text(value, &["created", "creationDate"]),
                index,
                "creation timestamp",
                &mut losses,
            ),
            modified: imported_timestamp(
                json_text(value, &["modified", "revisionDate"]),
                index,
                "modification timestamp",
                &mut losses,
            ),
        });
        if kind == ItemKind::SecureNote && (bitwarden || raw(value, "password").is_none()) {
            // The note body is the primary secret, never searchable/listed notes.
            item.entry.notes = None;
        }
        // Rich external imports replace metadata just like portable imports.
        item.kind = kind;
        item.additional_urls = urls.into_iter().skip(1).collect();
        item.password_changed = raw(value, "password_changed")
            .or_else(|| raw(login, "passwordRevisionDate"))
            .map(|value| {
                imported_timestamp(Some(value), index, "password change timestamp", &mut losses)
            });
        if let Some(history) = value
            .get("passwordHistory")
            .or_else(|| value.get("password_history"))
            .and_then(Value::as_array)
        {
            for revision in history {
                if let Some(password) = raw(revision, "password") {
                    item.password_history.push(PortableRevision {
                        password: password.into(),
                        changed: imported_timestamp(
                            json_text(revision, &["changed", "lastUsedDate"])
                                .or_else(|| Some(item.entry.modified.to_string())),
                            index,
                            "password history timestamp",
                            &mut losses,
                        ),
                    });
                } else {
                    losses.warn(index, "unsupported password history record omitted");
                }
            }
            // Bitwarden exports newest first; local history is oldest first.
            if value.get("passwordHistory").is_some() {
                item.password_history.reverse();
            }
        }
        totp(
            &mut item,
            raw(login, "totp").or_else(|| raw(value, "totp")),
            index,
            &mut losses,
        );
        for custom in value
            .get("fields")
            .or_else(|| value.get("custom_fields"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(name) = json_text(custom, &["name"]) else {
                losses.warn(index, "unnamed custom field omitted");
                continue;
            };
            let field_type = custom.get("type").and_then(Value::as_u64).unwrap_or(0);
            if field_type == 3 {
                losses.warn(
                    index,
                    "linked custom field omitted; linked-field behavior is unsupported",
                );
                continue;
            }
            if field_type > 3 {
                losses.warn(
                    index,
                    "unknown custom-field type retained as a secret field",
                );
            }
            let secret = custom
                .get("secret")
                .and_then(Value::as_bool)
                .unwrap_or(field_type == 1 || field_type > 3);
            let value = match custom.get("value") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(value)) => value.clone(),
                Some(value) => {
                    losses.warn(index, "non-text custom field retained as JSON text");
                    value.to_string()
                }
            };
            item.custom_fields.push(CustomField {
                name,
                value: value.into(),
                secret,
            });
        }
        if kind == ItemKind::PaymentCard {
            let card = value.get("card").unwrap_or(value);
            item.entry.username = raw(card, "cardholderName").or(item.entry.username.take());
            for (key, label, secret) in [
                ("brand", "brand", false),
                ("expMonth", "expiration month", false),
                ("expYear", "expiration year", false),
                ("code", "cvv", true),
            ] {
                field(&mut item, label, raw(card, key), secret);
            }
        }
        if kind == ItemKind::Identity {
            let identity = value.get("identity").unwrap_or(value);
            item.entry.username = raw(identity, "email").or(item.entry.username.take());
            for (key, label, secret) in [
                ("title", "title", false),
                ("firstName", "first name", false),
                ("middleName", "middle name", false),
                ("lastName", "last name", false),
                ("address1", "address line 1", false),
                ("address2", "address line 2", false),
                ("address3", "address line 3", false),
                ("city", "city", false),
                ("state", "state", false),
                ("postalCode", "postal code", false),
                ("country", "country", false),
                ("company", "organization", false),
                ("email", "email", false),
                ("phone", "phone number", false),
                ("username", "username", false),
                ("ssn", "ssn", true),
                ("passportNumber", "passport number", true),
                ("licenseNumber", "license number", true),
            ] {
                field(&mut item, label, raw(identity, key), secret);
            }
        }
        if kind == ItemKind::SshKey {
            let key = value.get("sshKey").unwrap_or(value);
            field(&mut item, "public key", raw(key, "publicKey"), false);
            field(
                &mut item,
                "key fingerprint",
                raw(key, "keyFingerprint"),
                false,
            );
        }
        if let Some(folder_id) = value.get("folderId").and_then(Value::as_str) {
            if let Some(folder) = folders.get(folder_id) {
                item.add_tag(folder);
            } else {
                losses.warn(index, "folder reference could not be resolved");
            }
        }
        item.favorite = value.get("favorite").and_then(Value::as_bool) == Some(true);
        for tag in value
            .get("tags")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            item.add_tag(tag);
        }
        for (object, key, message) in [
            (
                login,
                "fido2Credentials",
                "passkeys omitted; this external passkey import format is unsupported",
            ),
            (
                value,
                "attachments",
                "attachments omitted; file attachments are unsupported",
            ),
            (value, "collectionIds", "collection membership omitted"),
        ] {
            if object
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(|values| !values.is_empty())
            {
                losses.warn(index, message);
            }
        }
        if value
            .get("reprompt")
            .and_then(Value::as_u64)
            .is_some_and(|v| v != 0)
        {
            losses.warn(index, "per-item master-password reprompt policy omitted");
        }
        if value.get("organizationId").is_some_and(|v| !v.is_null()) {
            losses.warn(index, "organization ownership and access policies omitted");
        }
        // Preserve additional export data in an encrypted secret field instead
        // of silently dropping properties added by an exporter or provider.
        let known = [
            "id",
            "type",
            "kind",
            "name",
            "title",
            "username",
            "password",
            "url",
            "website",
            "notes",
            "note",
            "created",
            "creationDate",
            "modified",
            "revisionDate",
            "login",
            "card",
            "identity",
            "sshKey",
            "secureNote",
            "fields",
            "custom_fields",
            "additional_urls",
            "password_changed",
            "passwordHistory",
            "password_history",
            "totp",
            "folderId",
            "favorite",
            "tags",
            "reprompt",
            "organizationId",
            "collectionIds",
            "attachments",
        ];
        let mut extra = unknown_properties(value, &known);
        // Exporters can add data inside supported structures too. Preserve
        // unknown nested properties without exposing their values in reports.
        for (key, expected_kind, known) in [
            (
                "login",
                ItemKind::Login,
                &[
                    "username",
                    "password",
                    "totp",
                    "uris",
                    "passwordRevisionDate",
                    "fido2Credentials",
                ][..],
            ),
            (
                "card",
                ItemKind::PaymentCard,
                &[
                    "number",
                    "cardholderName",
                    "brand",
                    "expMonth",
                    "expYear",
                    "code",
                ][..],
            ),
            (
                "identity",
                ItemKind::Identity,
                &[
                    "title",
                    "firstName",
                    "middleName",
                    "lastName",
                    "address1",
                    "address2",
                    "address3",
                    "city",
                    "state",
                    "postalCode",
                    "country",
                    "company",
                    "email",
                    "phone",
                    "username",
                    "ssn",
                    "passportNumber",
                    "licenseNumber",
                ][..],
            ),
            (
                "sshKey",
                ItemKind::SshKey,
                &["privateKey", "publicKey", "keyFingerprint"][..],
            ),
            ("secureNote", ItemKind::SecureNote, &["type"][..]),
        ] {
            if let Some(nested) = value.get(key).filter(|value| !value.is_null()) {
                let unknown = unknown_properties(nested, known);
                if kind != expected_kind || !nested.is_object() {
                    extra.insert(key.into(), nested.clone());
                } else if !unknown.is_empty() {
                    extra.insert(key.into(), Value::Object(unknown));
                }
            }
        }
        for (key, records, known) in [
            ("uris", login.get("uris"), &["uri", "match"][..]),
            (
                "fields",
                value.get("fields").or_else(|| value.get("custom_fields")),
                &["name", "value", "type", "secret", "linkedId"][..],
            ),
            (
                "password_history",
                value
                    .get("passwordHistory")
                    .or_else(|| value.get("password_history")),
                &["password", "changed", "lastUsedDate"][..],
            ),
        ] {
            if let Some(records) = records.and_then(Value::as_array) {
                let unknown: Vec<_> = records
                    .iter()
                    .enumerate()
                    .filter_map(|(position, record)| {
                        let properties = unknown_properties(record, known);
                        (!properties.is_empty())
                            .then(|| json!({ "position": position + 1, "properties": properties }))
                    })
                    .collect();
                if !unknown.is_empty() {
                    extra.insert(key.into(), Value::Array(unknown));
                }
            }
        }
        if !extra.is_empty() {
            field(
                &mut item,
                "imported extra data",
                Some(Value::Object(extra).to_string()),
                true,
            );
            losses.warn(
                index,
                "additional JSON properties retained as a secret field; their behavior is \
                 unsupported",
            );
        }
        let mut field_names = HashSet::new();
        for field in &mut item.custom_fields {
            if !field_names.insert(field.name.to_lowercase()) {
                let base = field.name.clone();
                let mut suffix = 2;
                loop {
                    let name = format!("{base} (imported {suffix})");
                    if field_names.insert(name.to_lowercase()) {
                        field.name = name;
                        break;
                    }
                    suffix += 1;
                }
                losses.warn(
                    index,
                    "duplicate custom field renamed to preserve both values",
                );
            }
        }
        item.portable = bitwarden
            || value.get("type").is_some()
            || value.get("kind").is_some()
            || !item.additional_urls.is_empty()
            || !item.custom_fields.is_empty()
            || item.password_changed.is_some()
            || !item.password_history.is_empty()
            || item.totp.is_some();
        losses.source_positions.push(index);
        items.push(item);
    }
    if items.is_empty() && losses.unsupported == 0 {
        return Err(format!("no supported entries were found in {path:?}"));
    }
    Ok((items, losses))
}

/// Headers with a dedicated meaning; any other non-empty column is kept as a
/// secret field. Primary-secret aliases are added per item kind.
const KNOWN_CSV_COLUMNS: &[&str] = &[
    "id",
    "name",
    "title",
    "password",
    "loginpassword",
    "username",
    "loginusername",
    "login",
    "url",
    "website",
    "loginuri",
    "formactionorigin",
    "notes",
    "note",
    "extra",
    "comments",
    "created",
    "timecreated",
    "modified",
    "timemodified",
    "timepasswordchanged",
    "type",
    "kind",
    "totp",
    "logintotp",
    "folder",
    "grouping",
    "group",
    "tags",
    "favorite",
    "fav",
];

/// The primary secret's column, and the columns left over to retain as
/// secret fields, for one family of item kinds.
struct KindColumns {
    primary: Option<usize>,
    extra: Vec<usize>,
}

fn kind_columns(headers: &[String], primary_aliases: &[&str]) -> KindColumns {
    KindColumns {
        primary: column(headers, primary_aliases),
        extra: (0..headers.len())
            .filter(|&i| {
                let header = headers[i].as_str();
                !KNOWN_CSV_COLUMNS.contains(&header) && !primary_aliases.contains(&header)
            })
            .collect(),
    }
}

/// The first column whose normalized header is one of `aliases`.
fn column(headers: &[String], aliases: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|header| aliases.contains(&header.as_str()))
}

/// A cell's untrimmed text, when it is non-empty.
fn cell(row: &csv::StringRecord, column: Option<usize>) -> Option<&str> {
    column
        .and_then(|i| row.get(i))
        .filter(|value| !value.is_empty())
}

/// A cell's trimmed text, when that is non-empty.
fn trimmed(row: &csv::StringRecord, column: Option<usize>) -> Option<String> {
    cell(row, column)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

pub(super) fn csv_with_losses(
    contents: &str,
    path: &str,
) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
    let mut reader = csv::Reader::from_reader(contents.as_bytes());
    let source_headers = reader
        .headers()
        .map_err(|e| format!("invalid CSV headers in {path:?}: {e}"))?
        .clone();
    let headers: Vec<_> = source_headers.iter().map(normalized_header).collect();
    // Resolve each field's column once, not once per row.
    let kind_column = column(&headers, &["type", "kind"]);
    let name_column = column(&headers, &["name", "title"]);
    let name_url_column = column(&headers, &["url", "website", "loginuri"]);
    let url_column = column(
        &headers,
        &["url", "website", "loginuri", "formactionorigin"],
    );
    let note_column = column(&headers, &["notes", "note", "extra", "comments"]);
    let username_column = column(&headers, &["username", "loginusername", "login"]);
    let created_column = column(&headers, &["created", "timecreated"]);
    let modified_column = column(
        &headers,
        &["modified", "timemodified", "timepasswordchanged"],
    );
    let folder_column = column(&headers, &["folder", "grouping", "group"]);
    let tags_column = column(&headers, &["tags"]);
    let favorite_column = column(&headers, &["favorite", "fav"]);
    let totp_column = column(&headers, &["totp", "logintotp"]);
    let card_columns = kind_columns(
        &headers,
        &["password", "loginpassword", "number", "cardnumber"],
    );
    let ssh_columns = kind_columns(&headers, &["password", "loginpassword", "privatekey"]);
    let other_columns = kind_columns(&headers, &["password", "loginpassword"]);
    let mut items = Vec::new();
    let mut losses = ImportLosses::default();
    for (position, row) in reader.records().enumerate() {
        let index = position + 1;
        if index > MAX_IMPORT_ITEMS {
            return Err(format!(
                "import contains more than the {MAX_IMPORT_ITEMS} item limit"
            ));
        }
        let row = row.map_err(|e| format!("invalid CSV data in {path:?}: {e}"))?;
        let kind = match trimmed(&row, kind_column).as_deref() {
            None | Some("login") | Some("1") => ItemKind::Login,
            Some("note") | Some("secure-note") | Some("2") => ItemKind::SecureNote,
            Some("card") | Some("payment-card") | Some("3") => ItemKind::PaymentCard,
            Some("identity") | Some("4") => ItemKind::Identity,
            Some("ssh-key") | Some("5") => ItemKind::SshKey,
            Some("wifi") => ItemKind::Wifi,
            Some("software-license") => ItemKind::SoftwareLicense,
            Some("api-secret") => ItemKind::ApiSecret,
            Some(_) => {
                losses.unsupported += 1;
                losses.warn(index, "unsupported item type; row was not imported");
                continue;
            }
        };
        let name = trimmed(&row, name_column)
            .or_else(|| trimmed(&row, name_url_column))
            .ok_or_else(|| format!("source item {index} in {path:?} has no name or URL"))?;
        let columns = match kind {
            ItemKind::PaymentCard => &card_columns,
            ItemKind::SshKey => &ssh_columns,
            _ => &other_columns,
        };
        let note = cell(&row, note_column).map(str::to_owned);
        // Unlike other cells, an empty password column still counts as present.
        let mut password = columns
            .primary
            .and_then(|i| row.get(i))
            .map(str::to_owned)
            .or_else(|| (kind == ItemKind::SecureNote).then(|| note.clone().unwrap_or_default()))
            .or_else(|| (kind == ItemKind::Identity).then(String::new))
            .ok_or_else(|| format!("source item {index} in {path:?} has no password"))?;
        if kind == ItemKind::SecureNote && password.is_empty() {
            password = note.clone().unwrap_or_default();
        }
        let mut item = ImportedItem::login(VaultEntry {
            id: 0,
            name,
            password: password.into(),
            username: cell(&row, username_column).map(str::to_owned),
            url: trimmed(&row, url_column),
            notes: note.map(Into::into),
            created: imported_timestamp(
                trimmed(&row, created_column),
                index,
                "creation timestamp",
                &mut losses,
            ),
            modified: imported_timestamp(
                trimmed(&row, modified_column),
                index,
                "modification timestamp",
                &mut losses,
            ),
        });
        item.kind = kind;
        if let Some(folder) = trimmed(&row, folder_column) {
            item.add_tag(&folder);
        }
        for tag in trimmed(&row, tags_column)
            .iter()
            .flat_map(|tags| tags.split([',', ';']))
        {
            item.add_tag(tag);
        }
        item.favorite = trimmed(&row, favorite_column)
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "True" | "yes"));
        if kind == ItemKind::SecureNote
            && let Some(notes) = item
                .entry
                .notes
                .take()
                .filter(|notes| !notes.is_empty() && notes != &item.entry.password)
        {
            field(&mut item, "imported note", Some(notes.expose_owned()), true);
        }
        totp(&mut item, trimmed(&row, totp_column), index, &mut losses);
        for &column in &columns.extra {
            if let Some(value) = cell(&row, Some(column)) {
                // Unknown columns can contain arbitrary secrets. Retain them in
                // encrypted secret fields rather than expose or discard them.
                field(
                    &mut item,
                    &format!("CSV {}", source_headers.get(column).unwrap_or("field")),
                    Some(value.into()),
                    true,
                );
                losses.warn(
                    index,
                    "additional CSV column retained as a secret field; column-specific behavior \
                     is unavailable",
                );
            }
        }
        item.portable =
            kind != ItemKind::Login || !item.custom_fields.is_empty() || item.totp.is_some();
        losses.source_positions.push(index);
        items.push(item);
    }
    Ok((items, losses))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitwarden_preserves_all_supported_types_and_reports_unsupported_data_without_secrets() {
        let document = json!({ "encrypted": false, "folders": [{ "id": "folder", "name": "Work" }], "items": [
            { "type": 1, "name": "Account", "folderId": "folder", "favorite": true,
                "fields": [{ "name": "token", "value": "synthetic-token", "type": 1 }],
                "login": { "username": "alice", "password": " padded-password ", "totp": "JBSWY3DPEHPK3PXP",
                    "uris": [{ "uri": "https://one.example" }, { "uri": "https://two.example", "match": 1 }],
                    "fido2Credentials": [{ "keyValue": "synthetic-passkey" }] },
                "passwordHistory": [{ "password": "newer", "lastUsedDate": "2025-02-01" }, { "password": "older", "lastUsedDate": "2025-01-01" }] },
            { "type": 2, "name": "Note", "notes": "synthetic-note" },
            { "type": 3, "name": "Card", "card": { "number": "synthetic-number", "cardholderName": "Alice", "expMonth": "09", "expYear": "2030", "code": "synthetic-cvv" } },
            { "type": 4, "name": "Identity", "identity": { "email": "alice@example.com", "firstName": "Alice", "address1": "Example St", "ssn": "synthetic-ssn" } },
            { "type": 5, "name": "SSH", "sshKey": { "privateKey": "synthetic-private-key", "publicKey": "public-key", "keyFingerprint": "fingerprint" }, "attachments": [{ "id": "attachment" }] },
            { "type": 999, "name": "Future", "password": "synthetic-future-secret" }
        ] });
        let (items, losses) = external_json(document, "synthetic.json").unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(losses.unsupported, 1);
        assert_eq!(items[0].entry.password, " padded-password ");
        assert_eq!(items[0].additional_urls, ["https://two.example"]);
        assert!(items[0].totp.is_some());
        assert_eq!(items[0].password_history[0].password, "older");
        assert_eq!(items[0].tags, ["Work"]);
        assert!(items[0].favorite);
        assert!(
            !items[0]
                .custom_fields
                .iter()
                .any(|f| f.name == "folder" || f.name == "favorite")
        );
        assert!(
            items[0]
                .custom_fields
                .iter()
                .any(|f| f.name == "token" && f.secret)
        );
        assert_eq!(items[1].entry.password, "synthetic-note");
        assert!(
            items[1].entry.notes.is_none(),
            "note bodies must not appear in ordinary listings"
        );
        assert_eq!(items[2].entry.password, "synthetic-number");
        assert!(
            items[2]
                .custom_fields
                .iter()
                .any(|f| f.name == "cvv" && f.secret)
        );
        assert!(
            items[3]
                .custom_fields
                .iter()
                .any(|f| f.name == "ssn" && f.secret)
        );
        assert_eq!(items[4].entry.password, "synthetic-private-key");
        let report = losses.messages.join("\n");
        assert!(report.contains("passkeys"));
        assert!(report.contains("attachments"));
        assert!(!report.contains("synthetic-"));
        assert!(!report.contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn unsupported_authenticators_and_extra_columns_are_retained_without_echoing_values() {
        let (items, losses) = external_json(json!([{ "name": "Account", "password": "secret", "totp": "steam://synthetic-seed", "newFeature": "synthetic-extra" }]), "synthetic.json").unwrap();
        assert!(items[0].totp.is_none());
        assert_eq!(items[0].custom_fields.len(), 2);
        assert!(items[0].custom_fields.iter().all(|f| f.secret));
        assert_eq!(losses.count, 2);
        assert!(!losses.messages.join("\n").contains("synthetic"));
        let (items, losses) = csv_with_losses(
            "name,login_username,login_password,login_totp,api_token\nAccount,alice, padded \
             ,JBSWY3DPEHPK3PXP,synthetic-token\n",
            "synthetic.csv",
        )
        .unwrap();
        assert_eq!(items[0].entry.password, " padded ");
        assert!(items[0].totp.is_some());
        assert_eq!(items[0].custom_fields[0].name, "CSV api_token");
        assert!(items[0].custom_fields[0].secret);
        assert_eq!(losses.count, 1);
        assert!(!losses.messages[0].contains("synthetic-token"));
    }

    #[test]
    fn encrypted_exports_are_rejected_and_loss_output_is_bounded() {
        assert!(
            external_json(json!({ "encrypted": true, "items": [] }), "synthetic.json").is_err()
        );
        let (items, losses) = external_json(
            json!({ "items": (0..150).map(|_| json!({ "type": 999 })).collect::<Vec<_>>() }),
            "synthetic.json",
        )
        .unwrap();
        assert!(items.is_empty());
        assert_eq!(losses.unsupported, 150);
        assert_eq!(losses.count, 150);
        assert_eq!(losses.messages.len(), 100);
    }

    #[test]
    fn nested_export_extensions_and_boolean_fields_are_preserved() {
        let (items, losses) = external_json(json!({ "items": [{
            "type": 1, "name": "Account",
            "login": { "password": "secret", "futureSecret": "synthetic-nested",
                "uris": [{ "uri": "https://example.com", "futurePolicy": "synthetic-policy" }] },
            "fields": [{ "name": "enabled", "type": 2, "value": false, "futureFlag": "synthetic-flag" }]
        }] }), "synthetic.json").unwrap();
        assert_eq!(items[0].custom_fields[0].value, "false");
        let extra = items[0]
            .custom_fields
            .iter()
            .find(|field| field.name == "imported extra data")
            .unwrap();
        assert!(extra.secret);
        let data: Value = serde_json::from_str(&extra.value).unwrap();
        assert_eq!(data["login"]["futureSecret"], "synthetic-nested");
        assert_eq!(
            data["uris"][0]["properties"]["futurePolicy"],
            "synthetic-policy"
        );
        assert_eq!(
            data["fields"][0]["properties"]["futureFlag"],
            "synthetic-flag"
        );
        assert_eq!(losses.count, 2);
        assert!(!losses.messages.join("\n").contains("synthetic"));
    }

    #[test]
    fn typed_csv_preserves_multiline_notes_and_card_or_key_secrets() {
        let (items, _) = csv_with_losses(
            "name,type,notes,password\nNote,secure-note,\"  first\nsecond  \
             \",\nSeparate,secure-note,additional note,primary secret\n",
            "synthetic.csv",
        )
        .unwrap();
        assert_eq!(items[0].entry.password, "  first\nsecond  ");
        assert!(items[0].entry.notes.is_none());
        assert_eq!(items[1].entry.password, "primary secret");
        assert_eq!(items[1].custom_fields[0].value, "additional note");
        assert!(items[1].custom_fields[0].secret);
        let (items, losses) = csv_with_losses(
            "name,type,number,cvv\nCard,payment-card,synthetic-number,synthetic-code\n",
            "synthetic.csv",
        )
        .unwrap();
        assert_eq!(items[0].entry.password, "synthetic-number");
        assert_eq!(items[0].kind, ItemKind::PaymentCard);
        assert_eq!(losses.count, 1);
        assert_eq!(items[0].custom_fields[0].value, "synthetic-code");
        let (items, _) = csv_with_losses(
            "name,type,private_key\nKey,ssh-key,\"line one\nline two\"\n",
            "synthetic.csv",
        )
        .unwrap();
        assert_eq!(items[0].entry.password, "line one\nline two");
    }
}

#[cfg(test)]
mod typed_fast_path_tests {
    use super::*;

    fn text(value: &impl AsRef<str>) -> String {
        value.as_ref().to_owned()
    }
    /// Import time replaces missing or invalid timestamps; compare it as one value.
    fn time(value: &Timestamp) -> String {
        let value = value.to_string();
        match crate::clock::parse(&value) {
            Some(at) if crate::clock::now().duration_since(at).as_secs().abs() < 600 => {
                "NOW".into()
            }
            _ => value,
        }
    }
    fn project(result: Result<(Vec<ImportedItem>, ImportLosses), String>) -> Value {
        let (items, losses) = match result {
            Ok(imported) => imported,
            Err(error) => return json!({ "error": error }),
        };
        let items: Vec<_> = items
            .iter()
            .map(|item| {
                json!({
                    "portable": item.portable,
                    "name": item.entry.name,
                    "username": item.entry.username,
                    "password": text(&item.entry.password),
                    "url": item.entry.url,
                    "notes": item.entry.notes.as_ref().map(text),
                    "created": time(&item.entry.created),
                    "modified": time(&item.entry.modified),
                    "kind": item.kind.to_string(),
                    "additional_urls": item.additional_urls,
                    "fields": item.custom_fields.iter()
                        .map(|field| (field.name.clone(), text(&field.value), field.secret))
                        .collect::<Vec<_>>(),
                    "password_changed": item.password_changed.as_ref().map(time),
                    "history": item.password_history.len(),
                    "totp": item.totp.as_ref().map(text),
                    "tags": item.tags,
                    "favorite": item.favorite,
                })
            })
            .collect();
        json!({
            "items": items,
            "unsupported": losses.unsupported,
            "count": losses.count,
            "messages": losses.messages,
            "positions": losses.source_positions,
        })
    }

    const ITEMS: &[&str] = &[
        r#"{"name": "Plain", "username": "alice", "password": "  exact pass \n", "url": " https://example.com "}"#,
        r#"{"title": "Titled", "password": "é\u0000x", "website": "https://w.example", "note": "n"}"#,
        r#"{"name": "   ", "title": "Ignored", "password": "p", "url": "https://fallback.example"}"#,
        r#"{"name": null, "title": "Null name", "password": "p"}"#,
        r#"{"password": "p"}"#,
        r#"{"name": "No password"}"#,
        r#"{"name": "Typed null", "type": null, "password": "p"}"#,
        r#"{"name": "Kind null", "kind": null, "password": "p"}"#,
        r#"{"name": "Type one", "type": 1, "password": "p"}"#,
        r#"{"name": "Type two", "type": 2, "password": "p"}"#,
        r#"{"name": "Type login", "type": "login", "password": "p"}"#,
        r#"{"name": "Kind login", "kind": "login", "password": "p"}"#,
        r#"{"name": "Type card", "type": "payment-card", "password": "p"}"#,
        r#"{"name": "Both", "type": "login", "kind": "login", "password": "p"}"#,
        r#"{"name": "Negative", "type": -1, "password": "p"}"#,
        r#"{"id": "abc", "type": 1, "name": "Bitwarden", "notes": null, "favorite": false, "reprompt": 0,
            "folderId": null, "organizationId": null, "collectionIds": null, "passwordHistory": null,
            "creationDate": "2024-01-01T00:00:00.000Z", "revisionDate": "2024-02-01T00:00:00.000Z",
            "login": {"fido2Credentials": [], "uris": [{"match": null, "uri": "https://bw.example"}],
                "username": "bw", "password": "bw-pass", "totp": null, "passwordRevisionDate": null}}"#,
        r#"{"type": 1, "name": "Reprompt", "reprompt": 1, "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Reprompt text", "reprompt": "1", "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Folder", "folderId": "f", "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Org", "organizationId": "o", "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Collections", "collectionIds": ["c"], "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Empty collections", "collectionIds": [], "attachments": [], "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "History", "passwordHistory": [], "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Fields", "fields": [{"name": "f", "value": "v"}], "login": {"password": "p"}}"#,
        r#"{"type": 1, "name": "Fido", "login": {"password": "p", "fido2Credentials": [{}]}}"#,
        r#"{"type": 1, "name": "Match", "login": {"password": "p", "uris": [{"uri": "https://m.example", "match": 1}]}}"#,
        r#"{"type": 1, "name": "Uri extra", "login": {"password": "p", "uris": [{"uri": "https://m.example", "x": 1}]}}"#,
        r#"{"type": 1, "name": "Null uri", "login": {"password": "p", "uris": [null]}}"#,
        r#"{"type": 1, "name": "Login null", "login": null, "password": "top"}"#,
        r#"{"name": "Login string", "login": "bob", "password": "top"}"#,
        r#"{"name": "Login empty", "login": {}, "password": "top", "username": "top-user"}"#,
        r#"{"name": "Login override", "login": {"password": "inner", "username": "in"}, "password": "outer", "username": "out"}"#,
        r#"{"name": "Totp", "password": "p", "totp": "JBSWY3DPEHPK3PXP"}"#,
        r#"{"name": "Bad totp", "password": "p", "totp": "steam://not-supported"}"#,
        r#"{"name": "Blank totp", "password": "p", "totp": "   "}"#,
        r#"{"name": "Times", "password": "p", "created": "yesterday", "modified": "2024-06-01 12:00:00 +00:00",
            "password_changed": "nope"}"#,
        r#"{"name": "Changed", "password": "p", "password_changed": "2023-01-01T00:00:00Z"}"#,
        r#"{"name": "Tags", "password": "p", "tags": ["a", "A", " b ", ""], "favorite": true}"#,
        r#"{"name": "Tag number", "password": "p", "tags": [1]}"#,
        r#"{"name": "Favorite text", "password": "p", "favorite": "yes"}"#,
        r#"{"name": "Urls", "password": "p", "url": "https://u.example", "additional_urls": ["https://u.example", " https://v.example "]}"#,
        r#"{"name": "Null url entry", "password": "p", "additional_urls": ["x", null]}"#,
        r#"{"name": "Duplicate", "name": "Second", "password": "p"}"#,
        r#"{"name": "Unknown null", "password": "p", "extra": null}"#,
        r#"{"name": "Unknown", "password": "p", "extra": 1}"#,
        r#"{"name": "Card null", "password": "p", "card": null, "secureNote": null}"#,
        r#""just a string""#,
    ];

    fn documents() -> Vec<String> {
        let mut documents = vec![
            "[]".into(),
            r#"{"items": []}"#.into(),
            r#"{"encrypted": true, "items": []}"#.into(),
            r#"{"passwordProtected": true, "items": [{"type": 1}]}"#.into(),
            r#"{"encrypted": "no", "items": []}"#.into(),
            r#"{"folders": [{"id": "f", "name": "Work"}], "items": [{"type": 1, "name": "F", "folderId": "f", "login": {"password": "p"}}]}"#.into(),
            r#"{"items": [], "items": []}"#.into(),
            r#"{"format": "other", "items": []}"#.into(),
            "{}".into(),
            "7".into(),
        ];
        for item in ITEMS {
            documents.push(format!("[{item}]"));
            documents.push(format!(
                r#"{{"encrypted": false, "folders": [], "items": [{item}]}}"#
            ));
        }
        documents.push(format!("[{}]", ITEMS[..5].join(",")));
        documents.push(format!(r#"{{"items": [{}, {}]}}"#, ITEMS[15], ITEMS[16]));
        documents
    }

    #[test]
    fn typed_external_import_matches_the_value_decoder() {
        let mut accepted = 0;
        for document in documents() {
            let reference = || {
                serde_json::from_str::<Value>(&document)
                    .map_err(|e| format!("invalid JSON in \"t.json\": {e}"))
                    .and_then(|root| external_json(root, "t.json"))
            };
            match simple_json(&document, "t.json") {
                Ok(None) => {}
                Ok(Some(fast)) => {
                    accepted += 1;
                    assert_eq!(project(Ok(fast)), project(reference()), "{document}");
                }
                Err(error) => assert_eq!(
                    json!({ "error": error }),
                    project(reference()),
                    "{document}"
                ),
            }
            assert_eq!(
                project(import_json_with_losses(&document, "t.json")),
                project(reference()),
                "{document}"
            );
        }
        // The common shapes, including a real Bitwarden login, use the fast path.
        assert!(accepted >= 25, "{accepted}");
        assert!(
            simple_json(
                &format!(
                    r#"{{"encrypted": false, "folders": [], "items": [{}]}}"#,
                    ITEMS[15]
                ),
                "t"
            )
            .unwrap()
            .is_some()
        );
    }
}
