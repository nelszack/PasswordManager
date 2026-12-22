use super::*;
use serde_json::Value;

// Typed fast path for plain login records (in generic arrays and unencrypted
// Bitwarden JSON). It decodes a record straight into secret-owning strings
// instead of a `Value` tree. Its accepted subset is deliberately narrow: every
// property it does not model exactly, any non-null value where the reference
// decoder would report a loss, and any other shape (an array where an object
// belongs, a number where text belongs…) makes it decline (`None`), so
// `external_record` remains the single definition of the semantics.
//
// Declining must not copy the record. serde's default visitor methods, derived
// structs (`unknown_field`) and serde_json's typed requests (`deserialize_map`,
// `deserialize_str`…) all describe the unexpected value or name in their
// error, which would leave an unwiped copy of a secret in the discarded
// message. So the decoder is written by hand: every read is a
// `deserialize_any`, every JSON shape is handled, and every decline is the
// same constant error ([`declined`]).

const DECLINED: &str = "record needs the full decoder";

fn declined<E: serde::de::Error>() -> E {
    E::custom(DECLINED)
}

/// An error type that keeps nothing, for parsing a kind name without
/// formatting it into a message.
#[derive(Debug)]
struct Discarded;
impl std::fmt::Display for Discarded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(DECLINED)
    }
}
impl std::error::Error for Discarded {}
impl serde::de::Error for Discarded {
    fn custom<T: std::fmt::Display>(_: T) -> Self {
        Discarded
    }
}

/// Visitor methods that decline, for each JSON shape a visitor does not
/// accept (`deserialize_any` reaches only these).
macro_rules! decline {
    (unit) => {
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Err(declined())
        }
    };
    (bool) => {
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Err(declined())
        }
    };
    (numbers) => {
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Err(declined())
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Err(declined())
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Err(declined())
        }
    };
    (signed) => {
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Err(declined())
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Err(declined())
        }
    };
    (str) => {
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Err(declined())
        }
    };
    (seq) => {
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
            Err(declined())
        }
    };
    (map) => {
        fn visit_map<A: serde::de::MapAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
            Err(declined())
        }
    };
    ($($shape:ident),+) => {
        $(decline!($shape);)+
    };
}

/// A fast-path value: read with `deserialize_any` into `$value`.
macro_rules! fast_value {
    ($(#[$meta:meta])* $name:ident -> $value:ty) => {
        $(#[$meta])*
        struct $name;
        impl<'de> serde::de::DeserializeSeed<'de> for $name {
            type Value = $value;
            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<$value, D::Error> {
                deserializer.deserialize_any(self)
            }
        }
    };
}

fast_value!(Text -> Option<SecretString>);
impl<'de> serde::de::Visitor<'de> for Text {
    type Value = Option<SecretString>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("text or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(value.into()))
    }
    decline!(bool, numbers, seq, map);
}

/// The next text element of a list, `None` at its end.
fn next_text<'de, A: serde::de::SeqAccess<'de>>(
    seq: &mut A,
) -> Result<Option<SecretString>, A::Error> {
    match seq.next_element_seed(Text)? {
        // A `null` element is something the reference reports differently.
        Some(None) => Err(declined()),
        Some(text) => Ok(text),
        None => Ok(None),
    }
}

fast_value!(Texts -> Option<Vec<SecretString>>);
impl<'de> serde::de::Visitor<'de> for Texts {
    type Value = Option<Vec<SecretString>>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of text or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut texts = Vec::new();
        while let Some(text) = next_text(&mut seq)? {
            texts.push(text);
        }
        Ok(Some(texts))
    }
    decline!(bool, numbers, str, map);
}

fast_value!(Flag -> Option<bool>);
impl<'de> serde::de::Visitor<'de> for Flag {
    type Value = Option<bool>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("true, false or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Some(value))
    }
    decline!(numbers, str, seq, map);
}

fast_value!(Count -> Option<u64>);
impl<'de> serde::de::Visitor<'de> for Count {
    type Value = Option<u64>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a whole number or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Some(value))
    }
    decline!(bool, signed, str, seq, map);
}

/// A Bitwarden numeric type or a generic kind name; which one is valid
/// depends on the export shape and is checked after decoding.
enum SimpleKind {
    Number(u64),
    Name(ItemKind),
}

fast_value!(Kind -> Option<SimpleKind>);
impl<'de> serde::de::Visitor<'de> for Kind {
    type Value = Option<SimpleKind>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an item type or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Some(SimpleKind::Number(value)))
    }
    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        ItemKind::deserialize(serde::de::value::StrDeserializer::<Discarded>::new(value))
            .map(|kind| Some(SimpleKind::Name(kind)))
            .map_err(|Discarded| declined())
    }
    decline!(bool, signed, seq, map);
}

fast_value!(
    /// Accepts only `null`, so a present-but-empty property cannot hide data.
    Null -> ()
);
impl<'de> serde::de::Visitor<'de> for Null {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    decline!(bool, numbers, str, seq, map);
}

fast_value!(
    /// Accepts only `null` or `[]`.
    Empty -> ()
);
impl<'de> serde::de::Visitor<'de> for Empty {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("null or an empty list")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        match seq.next_element::<serde::de::IgnoredAny>()? {
            Some(_) => Err(declined()),
            None => Ok(()),
        }
    }
    decline!(bool, numbers, str, map);
}

/// A property name out of `names`, as its position there, without copying
/// it; any other name declines.
struct Property(&'static [&'static str]);
impl<'de> serde::de::DeserializeSeed<'de> for Property {
    type Value = usize;
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        deserializer.deserialize_any(self)
    }
}
impl<'de> serde::de::Visitor<'de> for Property {
    type Value = usize;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a property name")
    }
    fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<usize, E> {
        self.0
            .iter()
            .position(|&known| known == name)
            .ok_or_else(declined)
    }
    decline!(unit, bool, numbers, seq, map);
}

/// Read an object whose property names are `names`, each at most once,
/// handing every property to `read` with its position in `names`.
fn properties<'de, A: serde::de::MapAccess<'de>>(
    map: &mut A,
    names: &'static [&'static str],
    mut read: impl FnMut(&mut A, usize) -> Result<(), A::Error>,
) -> Result<(), A::Error> {
    let mut seen = 0_u64;
    while let Some(name) = map.next_key_seed(Property(names))? {
        // The outline already rejected repeats; stay exact regardless.
        if seen & (1 << name) != 0 {
            return Err(declined());
        }
        seen |= 1 << name;
        read(map, name)?;
    }
    Ok(())
}

#[derive(Default)]
struct SimpleUri {
    uri: Option<SecretString>,
}

const URI_PROPERTIES: &[&str] = &["uri", "match"];
fast_value!(Uri -> SimpleUri);
impl<'de> serde::de::Visitor<'de> for Uri {
    type Value = SimpleUri;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a URI object")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<SimpleUri, A::Error> {
        let mut uri = SimpleUri::default();
        properties(&mut map, URI_PROPERTIES, |map, name| {
            match URI_PROPERTIES[name] {
                "uri" => uri.uri = map.next_value_seed(Text)?,
                _ => map.next_value_seed(Null)?,
            }
            Ok(())
        })?;
        Ok(uri)
    }
    decline!(unit, bool, numbers, str, seq);
}

fast_value!(Uris -> Option<Vec<SimpleUri>>);
impl<'de> serde::de::Visitor<'de> for Uris {
    type Value = Option<Vec<SimpleUri>>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a list of URI objects or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut uris = Vec::new();
        while let Some(uri) = seq.next_element_seed(Uri)? {
            uris.push(uri);
        }
        Ok(Some(uris))
    }
    decline!(bool, numbers, str, map);
}

#[derive(Default)]
struct SimpleLogin {
    username: Option<SecretString>,
    password: Option<SecretString>,
    totp: Option<SecretString>,
    uris: Option<Vec<SimpleUri>>,
    password_revision_date: Option<SecretString>,
}

const LOGIN_PROPERTIES: &[&str] = &[
    "username",
    "password",
    "totp",
    "uris",
    "passwordRevisionDate",
    "fido2Credentials",
];
fast_value!(Login -> Option<SimpleLogin>);
impl<'de> serde::de::Visitor<'de> for Login {
    type Value = Option<SimpleLogin>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a login object or null")
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut login = SimpleLogin::default();
        properties(&mut map, LOGIN_PROPERTIES, |map, name| {
            match LOGIN_PROPERTIES[name] {
                "username" => login.username = map.next_value_seed(Text)?,
                "password" => login.password = map.next_value_seed(Text)?,
                "totp" => login.totp = map.next_value_seed(Text)?,
                "uris" => login.uris = map.next_value_seed(Uris)?,
                "passwordRevisionDate" => {
                    login.password_revision_date = map.next_value_seed(Text)?
                }
                _ => map.next_value_seed(Empty)?,
            }
            Ok(())
        })?;
        Ok(Some(login))
    }
    decline!(bool, numbers, str, seq);
}

/// A plain login record. `item_type` and `kind` are `Some(None)` for an
/// explicit `null`, `None` when absent.
#[derive(Default)]
struct SimpleItem {
    item_type: Option<Option<SimpleKind>>,
    kind: Option<Option<SimpleKind>>,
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
    creation_date: Option<SecretString>,
    revision_date: Option<SecretString>,
    login: Option<SimpleLogin>,
    additional_urls: Option<Vec<SecretString>>,
    totp: Option<SecretString>,
    password_changed: Option<SecretString>,
    tags: Option<Vec<SecretString>>,
    favorite: Option<bool>,
    reprompt: Option<u64>,
}

const ITEM_PROPERTIES: &[&str] = &[
    "type",
    "kind",
    "id",
    "name",
    "title",
    "username",
    "password",
    "url",
    "website",
    "notes",
    "note",
    "created",
    "modified",
    "creationDate",
    "revisionDate",
    "login",
    "additional_urls",
    "totp",
    "password_changed",
    "tags",
    "favorite",
    "reprompt",
    // Properties whose non-null (or non-empty) values carry data or report a
    // loss.
    "folderId",
    "organizationId",
    "collectionIds",
    "attachments",
    "passwordHistory",
    "password_history",
    "fields",
    "custom_fields",
    "card",
    "identity",
    "sshKey",
    "secureNote",
];
fast_value!(Item -> SimpleItem);
impl<'de> serde::de::Visitor<'de> for Item {
    type Value = SimpleItem;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a login record")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<SimpleItem, A::Error> {
        let mut item = SimpleItem::default();
        properties(&mut map, ITEM_PROPERTIES, |map, name| {
            let text = |map: &mut A| map.next_value_seed(Text);
            match ITEM_PROPERTIES[name] {
                "type" => item.item_type = Some(map.next_value_seed(Kind)?),
                "kind" => item.kind = Some(map.next_value_seed(Kind)?),
                // Known to the reference decoder and never used.
                "id" => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                "name" => item.name = text(map)?,
                "title" => item.title = text(map)?,
                "username" => item.username = text(map)?,
                "password" => item.password = text(map)?,
                "url" => item.url = text(map)?,
                "website" => item.website = text(map)?,
                "notes" => item.notes = text(map)?,
                "note" => item.note = text(map)?,
                "created" => item.created = text(map)?,
                "modified" => item.modified = text(map)?,
                "creationDate" => item.creation_date = text(map)?,
                "revisionDate" => item.revision_date = text(map)?,
                "login" => item.login = map.next_value_seed(Login)?,
                "additional_urls" => item.additional_urls = map.next_value_seed(Texts)?,
                "totp" => item.totp = text(map)?,
                "password_changed" => item.password_changed = text(map)?,
                "tags" => item.tags = map.next_value_seed(Texts)?,
                "favorite" => item.favorite = map.next_value_seed(Flag)?,
                "reprompt" => item.reprompt = map.next_value_seed(Count)?,
                "collectionIds" | "attachments" => map.next_value_seed(Empty)?,
                _ => map.next_value_seed(Null)?,
            }
            Ok(())
        })?;
        Ok(item)
    }
    decline!(unit, bool, numbers, str, seq);
}

/// Decode a plain login record, or decline with the constant error.
fn simple_item(record: &str) -> Result<SimpleItem, serde_json::Error> {
    use serde::de::DeserializeSeed;
    Item.deserialize(&mut serde_json::Deserializer::from_str(record))
}

fn simple_text(first: Option<SecretString>, second: Option<SecretString>) -> Option<String> {
    first
        .or(second)
        .map(|text| text.expose().trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// Convert one plain login record with the typed fast path, or `None` when it
/// needs [`external_record`]. Results match `external_record` on what it
/// accepts; nothing is recorded in `losses` before it decides.
fn simple_record(
    record: &str,
    index: usize,
    bitwarden: bool,
    losses: &mut ImportLosses,
    path: &str,
) -> Option<Result<Option<ImportedItem>, String>> {
    let value = simple_item(record).ok()?;
    let typed = value.item_type.is_some() || value.kind.is_some();
    if bitwarden {
        // Bitwarden reads only the numeric `type`; 1 is a login.
        match &value.item_type {
            Some(Some(SimpleKind::Number(1))) => {}
            None | Some(None) => {
                losses.unsupported += 1;
                losses.warn(index, "unsupported item type; item was not imported");
                return Some(Ok(None));
            }
            Some(Some(_)) => return None,
        }
    } else {
        match value.item_type.as_ref().or(value.kind.as_ref()) {
            None | Some(Some(SimpleKind::Name(ItemKind::Login))) => {}
            Some(_) => return None,
        }
    }
    Some(simple_login(value, index, bitwarden, typed, losses, path).map(Some))
}

fn simple_login(
    value: SimpleItem,
    index: usize,
    bitwarden: bool,
    typed: bool,
    losses: &mut ImportLosses,
    path: &str,
) -> Result<ImportedItem, String> {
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
        .or_else(|| bitwarden.then(SecretString::default))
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
            losses,
        ),
        modified: imported_timestamp(
            simple_text(value.modified, value.revision_date),
            index,
            "modification timestamp",
            losses,
        ),
    });
    item.kind = ItemKind::Login;
    item.additional_urls = urls.into_iter().skip(1).collect();
    item.password_changed = value
        .password_changed
        .or(login.password_revision_date)
        .map(|value| {
            imported_timestamp(
                Some(value.expose_owned()),
                index,
                "password change timestamp",
                losses,
            )
        });
    totp(
        &mut item,
        login.totp.or(value.totp).map(SecretString::expose_owned),
        index,
        losses,
    );
    item.favorite = value.favorite == Some(true);
    for tag in value.tags.into_iter().flatten() {
        item.add_tag(tag.expose());
    }
    if value.reprompt.is_some_and(|reprompt| reprompt != 0) {
        losses.warn(index, "per-item master-password reprompt policy omitted");
    }
    item.portable = bitwarden
        || typed
        || !item.additional_urls.is_empty()
        || !item.custom_fields.is_empty()
        || item.password_changed.is_some()
        || item.totp.is_some();
    losses.source_positions.push(index);
    Ok(item)
}

fn raw(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Properties outside `known`, copied into a wrapper that wipes them.
fn unknown_properties(value: &Value, known: &[&str]) -> SensitiveJson {
    SensitiveJson(Value::Object(
        value
            .as_object()
            .into_iter()
            .flat_map(|object| object.iter())
            .filter(|(key, value)| !known.contains(&key.as_str()) && !value.is_null())
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    ))
}

/// `value` as JSON text. `to_string` grows an ordinary `String` and frees each
/// outgrown allocation unwiped; a [`SecretBuffer`] wipes them, and its final
/// allocation becomes the returned text without another copy.
fn secret_json_text(value: &Value) -> String {
    let mut text = crate::secret::SecretBuffer::default();
    if serde_json::to_writer(&mut text, value).is_err() {
        // Unreachable: a `Value` always serializes and the buffer never fails.
        return String::new();
    }
    match String::from_utf8(std::mem::take(&mut *text.into_inner())) {
        Ok(text) => text,
        // Unreachable too: serde_json writes UTF-8. Wipe rather than leak.
        Err(error) => {
            zeroize::Zeroize::zeroize(&mut error.into_bytes());
            String::new()
        }
    }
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

/// Third-party JSON (a plain array or an unencrypted Bitwarden export), read
/// one record at a time. `outline` has already checked the document. Each
/// record's text is borrowed from it: plain logins decode with the typed fast
/// path, anything else as a wiped `Value` for [`external_record`].
pub(super) fn external(
    outline: &json::Outline,
    path: &str,
) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
    if outline.encrypted {
        return Err(
            "encrypted Bitwarden exports are unsupported; export unencrypted JSON first".into(),
        );
    }
    let bitwarden = outline.items.is_some();
    if !outline.array && outline.items != Some(true) {
        return Err("JSON import must be an array or a Bitwarden object with items".into());
    }
    let mut items = Vec::new();
    let mut losses = ImportLosses::default();
    let mut position = 0;
    outline.for_each_record(path, |record| {
        position += 1;
        let item = match simple_record(record, position, bitwarden, &mut losses, path) {
            Some(item) => item?,
            None => {
                // Cannot fail: the outline accepted this record.
                let value: SensitiveJson = serde_json::from_str(record)
                    .map_err(|e| format!("invalid JSON in {path:?}: {e}"))?;
                external_record(
                    &value,
                    position,
                    bitwarden,
                    &outline.folders,
                    &mut losses,
                    path,
                )?
            }
        };
        items.extend(item);
        Ok(())
    })?;
    if items.is_empty() && losses.unsupported == 0 {
        return Err(format!("no supported entries were found in {path:?}"));
    }
    Ok((items, losses))
}

/// Convert one external record (source item `index`); `None` when its type is
/// unsupported, which is counted as a loss.
fn external_record(
    value: &Value,
    index: usize,
    bitwarden: bool,
    folders: &HashMap<String, String>,
    losses: &mut ImportLosses,
    path: &str,
) -> Result<Option<ImportedItem>, String> {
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
                return Ok(None);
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
                    return Ok(None);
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
            losses,
        ),
        modified: imported_timestamp(
            json_text(value, &["modified", "revisionDate"]),
            index,
            "modification timestamp",
            losses,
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
        .map(|value| imported_timestamp(Some(value), index, "password change timestamp", losses));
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
                        losses,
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
        losses,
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
                secret_json_text(value)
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
    // Wrapped while it is assembled, so the copied values are wiped.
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
            let mut unknown = unknown_properties(nested, known);
            let extra = extra.object();
            if kind != expected_kind || !nested.is_object() {
                extra.insert(key.into(), nested.clone());
            } else if !unknown.object().is_empty() {
                extra.insert(key.into(), unknown.take());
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
            let mut unknown = SensitiveJson(Value::Array(Vec::new()));
            for (position, record) in records.iter().enumerate() {
                let mut properties = unknown_properties(record, known);
                if !properties.object().is_empty() {
                    let entry =
                        json!({ "position": position + 1, "properties": properties.take() });
                    if let Value::Array(unknown) = &mut unknown.0 {
                        unknown.push(entry);
                    }
                }
            }
            if unknown
                .as_array()
                .is_some_and(|unknown| !unknown.is_empty())
            {
                extra.object().insert(key.into(), unknown.take());
            }
        }
    }
    if !extra.object().is_empty() {
        field(
            &mut item,
            "imported extra data",
            Some(secret_json_text(&extra)),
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
    Ok(Some(item))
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

    fn external_json(
        document: Value,
        path: &str,
    ) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
        import_json_with_losses(&document.to_string(), path)
    }

    #[test]
    fn attachment_sizes_exclude_base64_padding() {
        assert_eq!(decoded_len(""), Some(0));
        assert_eq!(decoded_len("YQ=="), Some(1));
        assert_eq!(decoded_len("YWI="), Some(2));
        assert_eq!(decoded_len("YWJj"), Some(3));
        assert_eq!(decoded_len("YWJ"), None);
    }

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
    fn serde_json_marker_names_are_ordinary_properties() {
        // serde_json's private marker names are only property names here: the
        // record imports and its extra data keeps the object as written.
        let marker = json!({ "$serde_json::private::RawValue": "1" });
        let number = json!({ "$serde_json::private::Number": "1" });
        for (document, expected) in [
            (
                r#"[{"name":"A","password":"p","extra":{"$serde_json::private::RawValue":"1"}}]"#,
                json!({ "extra": marker }),
            ),
            (
                r#"{"items":[{"type":1,"name":"A","login":{"password":"p"},"extra":{"$serde_json::private::RawValue":"1"}}]}"#,
                json!({ "extra": marker }),
            ),
            (
                r#"[{"$serde_json::private::RawValue":"1","name":"A","password":"p"}]"#,
                marker.clone(),
            ),
            (
                r#"[{"name":"A","password":"p","extra":{"$serde_json::private::Number":"1"}}]"#,
                json!({ "extra": number }),
            ),
        ] {
            let (items, _) = import_json_with_losses(document, "t.json").expect(document);
            assert_eq!(items[0].entry.password.expose(), "p", "{document}");
            let extra = items[0]
                .custom_fields
                .iter()
                .find(|field| field.name == "imported extra data")
                .expect(document);
            let data: Value = serde_json::from_str(extra.value.expose()).unwrap();
            assert_eq!(data, expected, "{document}");
        }
    }

    #[test]
    fn retained_json_text_is_what_serde_json_writes() {
        for value in [
            json!(null),
            json!(false),
            json!(-1.5),
            json!("é\"\\\u{1}"),
            json!({ "a": [1, { "b": "x".repeat(5000) }], "c": {} }),
        ] {
            assert_eq!(secret_json_text(&value), value.to_string());
        }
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
mod streaming_tests {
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
        r#"{"name": "Null sections", "password": "p", "attachments": null, "fields": null, "identity": null}"#,
        r#"{"name": "Underscored", "password": "p", "_attachments": [], "_fields": null, "_card": null}"#,
        r#"{"name": "Positional login", "password": "outer", "login": ["alice", "inner", null, null, null]}"#,
        r#"{"name": "Positional uri", "password": "p", "login": {"uris": [["https://x.example", null]]}}"#,
        r#"["Positional record", "p"]"#,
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

    /// The whole-document semantics the streaming reader must keep: parse
    /// one tree, then convert its items in order.
    fn reference(document: &str) -> Result<(Vec<ImportedItem>, ImportLosses), String> {
        let root = SensitiveJson(
            serde_json::from_str(document)
                .map_err(|e| format!("invalid JSON in \"t.json\": {e}"))?,
        );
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
            .ok_or("JSON import must be an array or a Bitwarden object with items")?;
        let folders: HashMap<_, _> = root
            .get("folders")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|folder| {
                Some((
                    folder.get("id")?.as_str()?.to_owned(),
                    folder.get("name")?.as_str()?.to_owned(),
                ))
            })
            .collect();
        let mut items = Vec::new();
        let mut losses = ImportLosses::default();
        for (position, value) in values.iter().enumerate() {
            items.extend(external_record(
                value,
                position + 1,
                bitwarden,
                &folders,
                &mut losses,
                "t.json",
            )?);
        }
        if items.is_empty() && losses.unsupported == 0 {
            return Err("no supported entries were found in \"t.json\"".into());
        }
        Ok((items, losses))
    }

    #[test]
    fn streamed_external_import_matches_whole_document_conversion() {
        let mut repeated = 0;
        for document in documents() {
            let streamed = import_json_with_losses(&document, "t.json");
            if document.contains(r#""name": "Duplicate", "name""#)
                || document.contains(r#""items": [], "items""#)
            {
                repeated += 1;
                let error = streamed.err().unwrap_or_default();
                assert!(error.contains("repeats the JSON property"), "{error}");
                continue;
            }
            assert_eq!(
                project(streamed),
                project(reference(&document)),
                "{document}"
            );
        }
        assert_eq!(repeated, 3);
    }

    #[test]
    fn typed_records_match_the_value_decoder() {
        let mut accepted = 0;
        for document in documents() {
            let Ok(root) = serde_json::from_str::<Value>(&document) else {
                continue;
            };
            let bitwarden = root.get("items").is_some();
            let Some(records) = root
                .get("items")
                .and_then(Value::as_array)
                .or_else(|| root.as_array())
            else {
                continue;
            };
            for (position, record) in records.iter().enumerate() {
                let index = position + 1;
                let mut fast = ImportLosses::default();
                let Some(result) =
                    simple_record(&record.to_string(), index, bitwarden, &mut fast, "t.json")
                else {
                    assert_eq!(fast.count, 0, "{record}");
                    continue;
                };
                accepted += 1;
                let mut losses = ImportLosses::default();
                let reference = external_record(
                    record,
                    index,
                    bitwarden,
                    &HashMap::new(),
                    &mut losses,
                    "t.json",
                );
                let projected = |result: Result<Option<ImportedItem>, String>, losses| {
                    project(result.map(|item| (item.into_iter().collect(), losses)))
                };
                assert_eq!(
                    projected(result, fast),
                    projected(reference, losses),
                    "{record}"
                );
            }
        }
        // The common shapes, including a real Bitwarden login, use the fast path.
        assert!(accepted >= 25, "{accepted}");
        let mut losses = ImportLosses::default();
        assert!(simple_record(ITEMS[15], 1, true, &mut losses, "t").is_some());
        // The core benchmark's Bitwarden login.
        let bench = serde_json::to_string(&json!({
            "type": 1, "name": "Synthetic account 1",
            "creationDate": "2026-01-01T00:00:00Z", "revisionDate": "2026-01-01T00:00:00Z",
            "login": { "username": "person-1@example.invalid",
                "password": "  exact synthetic-password-1 \n",
                "uris": [{ "uri": "https://example.invalid" }] }
        }))
        .unwrap();
        assert!(matches!(
            simple_record(&bench, 1, true, &mut losses, "t"),
            Some(Ok(Some(_)))
        ));
    }

    /// Convert `record` both ways. `None` when the fast path declined (and
    /// then it must have recorded nothing); otherwise both projections.
    fn both_ways(record: &Value, bitwarden: bool) -> Option<(Value, Value)> {
        if let Err(error) = simple_item(&record.to_string()) {
            assert_constant(&error, &record.to_string());
        }
        let mut fast = ImportLosses::default();
        let Some(result) = simple_record(&record.to_string(), 1, bitwarden, &mut fast, "t.json")
        else {
            assert!(
                fast.count == 0 && fast.unsupported == 0 && fast.source_positions.is_empty(),
                "{record}"
            );
            return None;
        };
        let mut losses = ImportLosses::default();
        let reference =
            external_record(record, 1, bitwarden, &HashMap::new(), &mut losses, "t.json");
        let projected = |result: Result<Option<ImportedItem>, String>, losses| {
            project(result.map(|item| (item.into_iter().collect(), losses)))
        };
        Some((projected(result, fast), projected(reference, losses)))
    }

    /// A declined record's error is the constant message (and position),
    /// never any part of the record.
    fn assert_constant(error: &serde_json::Error, record: &str) {
        let message = error.to_string();
        assert_eq!(
            message.split(" at line ").next(),
            Some(DECLINED),
            "{record}"
        );
    }

    #[test]
    fn declining_copies_nothing_from_the_record() {
        const SECRET: &str = "synthetic-secret-7731";
        let hostile = [
            format!(r#"{{"name": "A", "password": "p", "login": "{SECRET}"}}"#),
            format!(r#"{{"name": "A", "password": ["{SECRET}"]}}"#),
            r#"{"name": "A", "password": 7731000017731}"#.to_owned(),
            r#"{"name": "A", "password": -7731000017731}"#.to_owned(),
            r#"{"name": "A", "password": 7731.25}"#.to_owned(),
            format!(r#"{{"name": "A", "password": "p", "{SECRET}": 1}}"#),
            format!(r#"{{"name": "A", "password": "p", "type": "{SECRET}"}}"#),
            format!(r#"{{"name": "A", "password": "p", "favorite": "{SECRET}"}}"#),
            format!(r#"{{"name": "A", "password": "p", "reprompt": "{SECRET}"}}"#),
            format!(r#"{{"name": "A", "password": "p", "tags": [7731000017731, "{SECRET}"]}}"#),
            format!(r#"{{"name": "A", "password": "p", "attachments": ["{SECRET}"]}}"#),
            format!(r#"{{"name": "A", "password": "p", "folderId": "{SECRET}"}}"#),
            format!(r#"{{"name": "A", "login": {{"password": {{"{SECRET}": "{SECRET}"}}}}}}"#),
            format!(r#"{{"name": "A", "login": {{"{SECRET}": "p"}}}}"#),
            format!(r#"{{"name": "A", "login": {{"uris": ["{SECRET}"]}}}}"#),
            format!(
                r#"{{"name": "A", "login": {{"uris": [{{"uri": "u", "match": "{SECRET}"}}]}}}}"#
            ),
            format!(r#"["login", null, null, "A", null, null, "{SECRET}"]"#),
            format!(r#""{SECRET}""#),
        ];
        for record in &hostile {
            let error = match simple_item(record) {
                Ok(_) => panic!("accepted {record}"),
                Err(error) => error,
            };
            assert_constant(&error, record);
            assert!(!error.to_string().contains("7731"), "{record}: {error}");
        }
    }

    #[test]
    fn the_fast_path_takes_only_objects_and_exact_property_names() {
        let record = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        // Arrays decode by position into derived structs: decline them at
        // every level, so the reference keeps them as extra data.
        for text in [
            r#"{"name": "A", "password": "outer", "login": ["alice", "inner", null, null, null]}"#,
            r#"{"name": "A", "password": "p", "login": {"uris": [["https://x.example", null]]}}"#,
        ] {
            assert!(both_ways(&record(text), false).is_none(), "{text}");
        }
        // A whole record by position: type, kind, id, name, title, username,
        // password, then the other fields up to `reprompt`.
        for (kind, bitwarden) in [(r#""login""#, false), ("1", true)] {
            let mut fields = vec!["null"; 22];
            (fields[0], fields[3], fields[6]) = (kind, r#""A""#, r#""p""#);
            let text = format!("[{}]", fields.join(","));
            assert!(both_ways(&record(&text), bitwarden).is_none(), "{text}");
        }
        let (items, _) = import_json_with_losses(
            r#"[{"name": "A", "password": "outer", "login": ["alice", "inner", null, null, null]}]"#,
            "t.json",
        )
        .unwrap();
        assert_eq!(items[0].entry.password.expose(), "outer");
        assert!(
            items[0]
                .custom_fields
                .iter()
                .any(|field| field.name == "imported extra data"
                    && field.value.expose().contains("inner"))
        );
        // The JSON names are recognised; the Rust field names are not.
        for name in ["attachments", "fields", "card", "identity"] {
            let plain = record(&format!(
                r#"{{"name": "A", "password": "p", "{name}": null}}"#
            ));
            let (fast, reference) = both_ways(&plain, false).expect(name);
            assert_eq!(fast, reference, "{name}");
            let underscored = record(&format!(
                r#"{{"name": "A", "password": "p", "_{name}": []}}"#
            ));
            assert!(both_ways(&underscored, false).is_none(), "_{name}");
            let (items, losses) =
                import_json_with_losses(&format!("[{underscored}]"), "t.json").unwrap();
            assert!(losses.count > 0, "_{name}");
            assert!(
                items[0]
                    .custom_fields
                    .iter()
                    .any(|field| field.value.expose().contains(&format!("_{name}"))),
                "_{name}"
            );
        }
    }

    /// A small deterministic generator (xorshift), so failures reproduce.
    struct Shapes(u64);
    impl Shapes {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
        fn pick(&mut self, choices: &[&str]) -> Value {
            serde_json::from_str(choices[self.below(choices.len())]).unwrap()
        }
        fn text(&mut self) -> Value {
            self.pick(&[
                "null",
                r#""""#,
                r#"" ""#,
                r#""Account""#,
                r#"" padded ""#,
                r#""p""#,
                r#""2024-01-01T00:00:00Z""#,
                r#""yesterday""#,
                r#""otpauth://totp/x?secret=JBSWY3DPEHPK3PXP""#,
                r#""https://example.com""#,
            ])
        }
        /// Field values by position, as a derived struct would read them:
        /// mostly `null`, which any optional field accepts, and now and then
        /// a login type, which the item's first field (`type`) needs.
        fn positional(&mut self, length: usize) -> Value {
            Value::Array(
                (0..length)
                    .map(|_| match self.below(10) {
                        0..6 => Value::Null,
                        6 => self.pick(&["1", r#""login""#]),
                        _ => self.text(),
                    })
                    .collect(),
            )
        }
        /// Any JSON value, of any shape.
        fn any(&mut self, depth: usize) -> Value {
            match self.below(if depth == 0 { 7 } else { 10 }) {
                6 => {
                    let length = self.below(9);
                    self.positional(length)
                }
                0 => self.text(),
                1 => self.pick(&["true", "false", "0", "1", "2", "-1", "1.5"]),
                2 => self.pick(&["[]", "{}", "[null]", r#"["login"]"#]),
                3..6 => self.pick(&["null", r#""p""#, "1"]),
                7 | 8 => Value::Array((0..self.below(4)).map(|_| self.any(depth - 1)).collect()),
                _ => {
                    let keys = ["uri", "username", "password", "name", "x", "_policy"];
                    Value::Object(
                        (0..self.below(3))
                            .map(|_| {
                                let key = keys[self.below(keys.len())].to_owned();
                                (key, self.any(depth - 1))
                            })
                            .collect(),
                    )
                }
            }
        }
        /// Usually the shape the fast path models for `key`; sometimes any.
        fn field(&mut self, key: &str) -> Value {
            if self.below(8) == 0 {
                return self.any(2);
            }
            match key {
                "type" | "kind" => {
                    self.pick(&["1", "2", r#""login""#, r#""secure-note""#, "null", r#""1""#])
                }
                "favorite" => self.pick(&["true", "false", "null"]),
                "reprompt" => self.pick(&["0", "1", "null"]),
                "additional_urls" | "tags" => {
                    Value::Array((0..self.below(3)).map(|_| self.text()).collect())
                }
                "collectionIds" | "attachments" | "fido2Credentials" => self.pick(&["[]", "null"]),
                "id" => self.any(1),
                "login" => self.record(LOGIN, 5),
                "uris" => Value::Array((0..self.below(3)).map(|_| self.record(URI, 1)).collect()),
                key if NULL_ONLY.contains(&key) => Value::Null,
                _ => self.text(),
            }
        }
        /// An object with some of `keys`, now and then an unmodelled one, and
        /// now and then not an object at all: in particular an array of
        /// `by_position` or a few more values, enough to fill the fast-path
        /// struct's fields by position.
        fn record(&mut self, keys: &[&str], by_position: usize) -> Value {
            match self.below(16) {
                0 => return self.any(2),
                1 | 2 => {
                    let length = by_position + self.below(3);
                    return self.positional(length);
                }
                _ => {}
            }
            let mut object = serde_json::Map::new();
            for key in keys {
                if self.below(3) == 0 {
                    let value = self.field(key);
                    object.insert((*key).into(), value);
                }
            }
            if self.below(6) == 0 {
                let extra = [
                    "_attachments",
                    "_fields",
                    "_card",
                    "_identity",
                    "_id",
                    "extra",
                    "uri",
                    "login",
                    "passwordRevisionDate",
                    "_policy",
                    "uris",
                ];
                let key = extra[self.below(extra.len())].to_owned();
                let value = self.any(2);
                object.insert(key, value);
            }
            Value::Object(object)
        }
    }
    const ITEM: &[&str] = &[
        "type",
        "kind",
        "id",
        "name",
        "title",
        "username",
        "password",
        "url",
        "website",
        "notes",
        "note",
        "created",
        "modified",
        "creationDate",
        "revisionDate",
        "login",
        "additional_urls",
        "totp",
        "password_changed",
        "tags",
        "favorite",
        "reprompt",
        "folderId",
        "organizationId",
        "collectionIds",
        "attachments",
        "passwordHistory",
        "password_history",
        "fields",
        "custom_fields",
        "card",
        "identity",
        "sshKey",
        "secureNote",
    ];
    const LOGIN: &[&str] = &[
        "username",
        "password",
        "totp",
        "uris",
        "passwordRevisionDate",
        "fido2Credentials",
    ];
    const URI: &[&str] = &["uri", "match"];
    /// Properties the fast path accepts only as `null`.
    const NULL_ONLY: &[&str] = &[
        "folderId",
        "organizationId",
        "passwordHistory",
        "password_history",
        "fields",
        "custom_fields",
        "card",
        "identity",
        "sshKey",
        "secureNote",
        "match",
    ];

    /// Records generated around the shapes the fast path models, with
    /// properties of the wrong shape (arrays, objects, numbers), positional
    /// arrays at every level, near-miss and unknown names: whatever the fast
    /// path accepts must convert exactly as the reference converts it.
    #[test]
    fn generated_records_convert_alike_on_both_paths() {
        let mut shapes = Shapes(0x9E37_79B9_7F4A_7C15);
        let (mut accepted, mut declined) = (0, 0);
        for case in 0..20_000 {
            let record = shapes.record(ITEM, 22);
            match both_ways(&record, case % 2 == 0) {
                Some((fast, reference)) => {
                    accepted += 1;
                    assert_eq!(fast, reference, "{record}");
                }
                None => declined += 1,
            }
        }
        // Both paths are exercised, not just the fallback.
        assert!(
            accepted > 2_000 && declined > 2_000,
            "{accepted} {declined}"
        );
    }

    #[test]
    fn rich_imports_reject_oversized_input_before_converting_items() {
        // A million empty Bitwarden items: unsupported records are counted,
        // never built, and the count limit stops the read.
        let document = format!(r#"{{"items":[{}{{}}]}}"#, "{},".repeat(MAX_IMPORT_ITEMS));
        assert_eq!(
            import_json_with_losses(&document, "t.json").err(),
            Some(json::too_many_items())
        );
        // The limit is checked by the outline, before the first item converts.
        let document = format!(
            r#"[{{"name":"first","password":"p"}},{{"fields":[{}0]}}]"#,
            "0,".repeat(json::MAX_RECORD_VALUES)
        );
        let error = import_json_with_losses(&document, "t.json").err().unwrap();
        assert!(error.contains("JSON values"), "{error}");
    }
}
