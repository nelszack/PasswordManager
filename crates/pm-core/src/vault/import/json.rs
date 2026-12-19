//! Bounded, streaming reading of JSON imports.
//!
//! An import is read twice, and never as one document tree:
//!
//! 1. [`outline`] checks every budget below without building anything (it
//!    allocates only for the few root properties it keeps), and collects the
//!    root facts conversion depends on wherever they appear in the file: the
//!    portable format and version, Bitwarden's encryption flags and folders.
//! 2. [`for_each_item`] streams the items again, one record at a time, into a
//!    bounded [`Value`] that is wiped when dropped, and hands each to the
//!    caller to convert before the next is read.
//!
//! Every limit is checked before the value it guards is allocated, so a small
//! file (a million `{}`, a deep nest, one huge string) cannot demand memory out
//! of proportion to what an import may legitimately produce. Repeated
//! properties are rejected at every level, in pass 1, rather than silently
//! resolved; each object remembers only hashes of its property names.
use super::*;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::cell::{Cell, RefCell};
use std::hash::{BuildHasher, RandomState};

/// Nesting levels below the document root (the root's item array is level 1,
/// each item level 2). Real exports use fewer than ten.
pub(super) const MAX_DEPTH: usize = 32;
/// JSON values (objects, arrays, strings, numbers…) in one item, or in any
/// other top-level record. A full portable item (128 fields, 128 URLs, 32
/// attachments and a long history) uses a few thousand.
pub(super) const MAX_RECORD_VALUES: usize = 16_384;
/// The longest string: a maximum-size attachment in standard base64.
pub(super) const MAX_STRING_BYTES: usize = attachments::MAX_ATTACHMENT_BYTES.div_ceil(3) * 4;
/// The longest property name.
pub(super) const MAX_KEY_BYTES: usize = item_rules::MAX_NAME_BYTES;
/// Properties of the root object. Exports use a handful.
pub(super) const MAX_ROOT_PROPERTIES: usize = 256;
/// Root metadata kept across the read (folder identifiers and names, the
/// format name), in bytes.
pub(super) const MAX_RETAINED_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn too_many_items() -> String {
    format!("import contains more than the {MAX_IMPORT_ITEMS} item limit")
}

/// Shared budget state. A limit violation or a conversion error is recorded
/// here and reported in place of the parser's positional error.
struct Limits {
    remaining: Cell<usize>,
    retained: Cell<usize>,
    failure: RefCell<Option<String>>,
    /// Randomly keyed, so no input can be built to collide property names.
    names: RandomState,
}

impl Limits {
    fn new() -> Self {
        Self {
            remaining: Cell::new(MAX_RECORD_VALUES),
            retained: Cell::new(0),
            failure: RefCell::new(None),
            names: RandomState::new(),
        }
    }
    /// Charge `bytes` of root metadata kept until the read ends.
    fn retain(&self, bytes: usize) -> Result<(), String> {
        let retained = self.retained.get().saturating_add(bytes);
        if retained > MAX_RETAINED_BYTES {
            return Err(format!(
                "import folder and format metadata exceeds {MAX_RETAINED_BYTES} bytes"
            ));
        }
        self.retained.set(retained);
        Ok(())
    }
    fn start_record(&self) {
        self.remaining.set(MAX_RECORD_VALUES);
    }
    fn fail<E: de::Error>(&self, message: String) -> E {
        self.failure.borrow_mut().get_or_insert(message);
        E::custom("import rejected")
    }
    fn value<E: de::Error>(&self) -> Result<(), E> {
        let remaining = self.remaining.get();
        if remaining == 0 {
            return Err(self.fail(format!(
                "an import item has more than {MAX_RECORD_VALUES} JSON values"
            )));
        }
        self.remaining.set(remaining - 1);
        Ok(())
    }
    fn text<E: de::Error>(&self, text: &str) -> Result<(), E> {
        if text.len() > MAX_STRING_BYTES {
            return Err(self.fail(format!("an import string exceeds {MAX_STRING_BYTES} bytes")));
        }
        Ok(())
    }
    fn error(&self, error: serde_json::Error, path: &str) -> String {
        self.failure
            .take()
            .unwrap_or_else(|| format!("invalid JSON in {path:?}: {error}"))
    }
}

/// One JSON value within a record, built (`build`) or only checked.
#[derive(Clone, Copy)]
struct Node<'a> {
    limits: &'a Limits,
    depth: usize,
    build: bool,
}

impl<'a> Node<'a> {
    fn child<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= MAX_DEPTH {
            return Err(self
                .limits
                .fail(format!("import JSON nests more than {MAX_DEPTH} levels")));
        }
        Ok(Self {
            depth: self.depth + 1,
            ..self
        })
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_> {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        self.limits.value()?;
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        self.limits.value()?;
        Ok(Value::from(value))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        self.limits.value()?;
        Ok(Value::from(value))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        self.limits.value()?;
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        self.limits.value()?;
        self.limits.text(value)?;
        Ok(if self.build {
            Value::String(value.to_owned())
        } else {
            Value::Null
        })
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        let mut value = Zeroizing::new(value);
        self.limits.value()?;
        self.limits.text(&value)?;
        Ok(if self.build {
            Value::String(std::mem::take(&mut *value))
        } else {
            Value::Null
        })
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.limits.value()?;
        Ok(Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        self.visit_unit()
    }
    fn visit_some<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        self.limits.value()?;
        let child = self.child()?;
        // Wrapped while it fills, so an error part-way still wipes it.
        let mut array = SensitiveJson(Value::Array(Vec::new()));
        while let Some(value) = seq.next_element_seed(child)? {
            if let Value::Array(values) = &mut array.0
                && self.build
            {
                values.push(value);
            }
        }
        Ok(array.take())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.limits.value()?;
        let child = self.child()?;
        let mut object = SensitiveJson(Value::Object(Map::new()));
        let mut names = HashSet::new();
        while let Some(key) = map.next_key_seed(Key {
            node: self,
            names: &mut names,
        })? {
            let value = map.next_value_seed(child)?;
            if let Value::Object(values) = &mut object.0
                && self.build
            {
                values.insert(key, value);
            }
        }
        Ok(object.take())
    }
}

fn duplicate(key: &str) -> String {
    let shown: String = key.chars().take(64).collect();
    format!("an import record repeats the JSON property {shown:?}")
}

/// A property name, checked before it is copied (and only copied when built).
/// `names` holds the hashes of the object's earlier names, which is how a
/// repeat is found whether or not the object is being built.
struct Key<'a, 'n> {
    node: Node<'a>,
    names: &'n mut HashSet<u64>,
}

impl<'de> DeserializeSeed<'de> for Key<'_, '_> {
    type Value = String;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Key<'_, '_> {
    type Value = String;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a property name")
    }
    fn visit_str<E: de::Error>(self, key: &str) -> Result<String, E> {
        let limits = self.node.limits;
        if key.len() > MAX_KEY_BYTES {
            return Err(limits.fail(format!(
                "an import property name exceeds {MAX_KEY_BYTES} bytes"
            )));
        }
        if !self.names.insert(limits.names.hash_one(key)) {
            return Err(limits.fail(duplicate(key)));
        }
        Ok(if self.node.build {
            key.to_owned()
        } else {
            String::new()
        })
    }
}

/// A root property that may be a list of records (items, folders,
/// collections…). Each element is one record with its own value budget and is
/// counted before it is read; any other value is one record.
struct Records<'a, 'f> {
    limits: &'a Limits,
    depth: usize,
    build: bool,
    is_array: &'a Cell<bool>,
    each: Option<&'f mut dyn FnMut(SensitiveJson) -> Result<(), String>>,
}

/// One element of a [`Records`] list.
struct Element<'a> {
    node: Node<'a>,
    count: &'a Cell<usize>,
}

impl<'de> DeserializeSeed<'de> for Element<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        let count = self.count.get() + 1;
        if count > MAX_IMPORT_ITEMS {
            return Err(self.node.limits.fail(too_many_items()));
        }
        self.count.set(count);
        self.node.limits.start_record();
        self.node.deserialize(deserializer)
    }
}

impl<'de> DeserializeSeed<'de> for Records<'_, '_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl Records<'_, '_> {
    /// A value that is not a list: one record.
    fn single(&self) -> Node<'_> {
        self.limits.start_record();
        Node {
            limits: self.limits,
            depth: self.depth.saturating_sub(1),
            build: false,
        }
    }
}

impl<'de> Visitor<'de> for Records<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        self.is_array.set(true);
        let count = Cell::new(0);
        let element = || Element {
            node: Node {
                limits: self.limits,
                depth: self.depth,
                build: self.build,
            },
            count: &count,
        };
        while let Some(record) = seq.next_element_seed(element())? {
            let record = SensitiveJson(record);
            if let Some(each) = self.each.as_mut() {
                each(record).map_err(|message| self.limits.fail::<A::Error>(message))?;
            }
        }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        self.single().visit_map(map).map(drop)
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> Result<(), E> {
        self.single().visit_bool(value).map(drop)
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<(), E> {
        self.single().visit_i64(value).map(drop)
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<(), E> {
        self.single().visit_u64(value).map(drop)
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<(), E> {
        self.single().visit_f64(value).map(drop)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.single().visit_str(value).map(drop)
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

/// Root facts collected by [`outline`].
#[derive(Default)]
pub(super) struct Outline {
    pub array: bool,
    /// `Some(is_array)` when the root object has an `items` property.
    pub items: Option<bool>,
    /// Bitwarden's `encrypted` or `passwordProtected` is `true`.
    pub encrypted: bool,
    /// The root `format`, when it is a string.
    pub format: Option<String>,
    pub version: Option<u64>,
    pub has_version: bool,
    pub exported_at: bool,
    /// Bitwarden folder names by identifier.
    pub folders: HashMap<String, String>,
}

struct OutlineVisitor<'a> {
    limits: &'a Limits,
    outline: &'a mut Outline,
}

impl<'de> Visitor<'de> for OutlineVisitor<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        let is_array = Cell::new(false);
        self.outline.array = true;
        Records {
            limits: self.limits,
            depth: 1,
            build: false,
            is_array: &is_array,
            each: None,
        }
        .visit_seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let limits = self.limits;
        let root = Node {
            limits,
            depth: 0,
            build: true,
        };
        // Names are copied one at a time to be matched; only hashes are kept.
        let mut names = HashSet::new();
        while let Some(key) = map.next_key_seed(Key {
            node: root,
            names: &mut names,
        })? {
            if names.len() > MAX_ROOT_PROPERTIES {
                return Err(limits.fail(format!(
                    "an import document has more than {MAX_ROOT_PROPERTIES} top-level properties"
                )));
            }
            let is_array = Cell::new(false);
            let records = Records {
                limits,
                depth: 2,
                build: false,
                is_array: &is_array,
                each: None,
            };
            match key.as_str() {
                "items" => {
                    map.next_value_seed(records)?;
                    self.outline.items = Some(is_array.get());
                }
                "folders" => {
                    let folders = &mut self.outline.folders;
                    let each: &mut dyn FnMut(SensitiveJson) -> Result<(), String> =
                        &mut |folder: SensitiveJson| {
                            if let (Some(id), Some(name)) = (
                                folder.get("id").and_then(Value::as_str),
                                folder.get("name").and_then(Value::as_str),
                            ) {
                                limits.retain(id.len() + name.len())?;
                                folders.insert(id.to_owned(), name.to_owned());
                            }
                            Ok(())
                        };
                    map.next_value_seed(Records {
                        build: true,
                        each: Some(each),
                        ..records
                    })?;
                }
                "encrypted" | "passwordProtected" | "format" | "version" | "exported_at" => {
                    limits.start_record();
                    let value = SensitiveJson(map.next_value_seed(root.child()?)?);
                    match key.as_str() {
                        "format" => {
                            let format = value.as_str().unwrap_or_default();
                            limits
                                .retain(format.len())
                                .map_err(|message| limits.fail(message))?;
                            self.outline.format = value.as_str().map(str::to_owned);
                        }
                        "version" => {
                            self.outline.has_version = true;
                            self.outline.version = value.as_u64();
                        }
                        "exported_at" => self.outline.exported_at = value.is_string(),
                        _ => self.outline.encrypted |= value.as_bool() == Some(true),
                    }
                }
                _ => map.next_value_seed(records)?,
            }
        }
        Ok(())
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.limits.text(value)
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

/// Pass 1: check the whole document against the import budgets and collect
/// its root facts. Item records are checked, never built.
pub(super) fn outline(contents: &str, path: &str) -> Result<Outline, String> {
    let limits = Limits::new();
    let mut outline = Outline::default();
    let mut deserializer = serde_json::Deserializer::from_str(contents);
    de::Deserializer::deserialize_any(
        &mut deserializer,
        OutlineVisitor {
            limits: &limits,
            outline: &mut outline,
        },
    )
    .and_then(|()| deserializer.end())
    .map_err(|error| limits.error(error, path))?;
    Ok(outline)
}

struct ItemsVisitor<'a, 'f> {
    limits: &'a Limits,
    each: &'f mut dyn FnMut(SensitiveJson) -> Result<(), String>,
}

impl<'de> Visitor<'de> for ItemsVisitor<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an import document")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<(), A::Error> {
        let is_array = Cell::new(false);
        Records {
            limits: self.limits,
            depth: 1,
            build: true,
            is_array: &is_array,
            each: Some(self.each),
        }
        .visit_seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // The outline rejected repeated properties, so `items` occurs once.
        while let Some(key) = map.next_key::<SecretString>()? {
            if key.expose() == "items" {
                let is_array = Cell::new(false);
                map.next_value_seed(Records {
                    limits: self.limits,
                    depth: 2,
                    build: true,
                    is_array: &is_array,
                    each: Some(&mut *self.each),
                })?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

/// Pass 2: stream the items (the root array, or the root object's `items`)
/// one bounded record at a time. An error from `each` stops the read and is
/// returned as is. Call only after [`outline`] accepted `contents`.
pub(super) fn for_each_item(
    contents: &str,
    path: &str,
    mut each: impl FnMut(SensitiveJson) -> Result<(), String>,
) -> Result<(), String> {
    let limits = Limits::new();
    let mut deserializer = serde_json::Deserializer::from_str(contents);
    de::Deserializer::deserialize_any(
        &mut deserializer,
        ItemsVisitor {
            limits: &limits,
            each: &mut each,
        },
    )
    .map_err(|error| limits.error(error, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejected(document: &str) -> String {
        match outline(document, "t.json") {
            Ok(_) => panic!("accepted {:.80}", document),
            Err(error) => error,
        }
    }

    #[test]
    fn excess_items_are_rejected_before_the_next_one_is_read() {
        // Three bytes per item: a million would otherwise allocate a record each.
        let mut document = String::from("[");
        for _ in 0..MAX_IMPORT_ITEMS {
            document.push_str("{},");
        }
        document.push_str("{}]");
        assert_eq!(rejected(&document), too_many_items());
        let bitwarden = format!(r#"{{"items": {}}}"#, document);
        assert_eq!(rejected(&bitwarden), too_many_items());
        // Exactly the limit is accepted.
        document.truncate(document.len() - 4);
        document.push(']');
        assert!(outline(&document, "t.json").unwrap().array);
    }

    #[test]
    fn deep_nesting_wide_records_and_long_strings_are_rejected() {
        let deep = format!(
            "[{}{}]",
            "[".repeat(MAX_DEPTH + 1),
            "]".repeat(MAX_DEPTH + 1)
        );
        assert!(rejected(&deep).contains("nests more than"));
        // Nesting far beyond serde_json's own recursion limit stops at ours.
        let deeper = format!(r#"{{"items":[{}]}}"#, "[".repeat(100_000));
        assert!(rejected(&deeper).contains("nests more than"));
        let wide = format!(r#"[{{"fields":[{}0]}}]"#, "0,".repeat(MAX_RECORD_VALUES));
        assert!(rejected(&wide).contains("JSON values"));
        // The budget is per record: many modest records are fine.
        let many = format!("[{}{{}}]", r#"{"fields":[0,0,0,0]},"#.repeat(10_000));
        assert!(outline(&many, "t.json").is_ok());
        let long = format!(r#"[{{"notes":"{}"}}]"#, "x".repeat(MAX_STRING_BYTES + 1));
        assert!(rejected(&long).contains("string exceeds"));
        let key = format!(r#"[{{"{}":1}}]"#, "k".repeat(MAX_KEY_BYTES + 1));
        assert!(rejected(&key).contains("property name exceeds"));
        // Root properties other than items are bounded too.
        let collections = format!(r#"{{"collections":[{}],"items":[]}}"#, "[".repeat(64));
        assert!(rejected(&collections).contains("nests more than"));
    }

    #[test]
    fn repeated_properties_are_rejected_at_every_level() {
        // Pass 1 finds repeats it never builds: in items, nested records and
        // root metadata that conversion ignores.
        for document in [
            r#"{"items": [], "items": []}"#,
            r#"{"encrypted": false, "encrypted": true, "items": []}"#,
            r#"[{"name": "a", "name": "b"}]"#,
            r#"[{"login": {"uris": [{"uri": "x", "uri": "y"}]}}]"#,
            r#"{"meta": {"x": 1, "x": 1}, "items": []}"#,
            r#"{"folders": [{"id": "f", "id": "g"}], "items": []}"#,
        ] {
            assert!(rejected(document).contains("repeats"), "{document}");
        }
        // The same name in different objects is not a repeat.
        assert!(outline(r#"[{"a": {"a": 1}}, {"a": 2}]"#, "t.json").is_ok());
        let mut items = Vec::new();
        let error = for_each_item(r#"[{"name":"a","name":"b"}]"#, "t.json", |record| {
            items.push(record.to_string());
            Ok(())
        })
        .unwrap_err();
        assert!(
            error.contains("repeats the JSON property \"name\""),
            "{error}"
        );
        assert!(items.is_empty());
    }

    #[test]
    fn root_properties_and_retained_metadata_are_bounded() {
        let properties = |count: usize| {
            let keys: Vec<_> = (0..count).map(|i| format!(r#""k{i}": 0"#)).collect();
            format!(r#"{{{}, "items": []}}"#, keys.join(","))
        };
        assert!(outline(&properties(MAX_ROOT_PROPERTIES - 1), "t.json").is_ok());
        assert!(rejected(&properties(MAX_ROOT_PROPERTIES)).contains("top-level properties"));
        // Folder names are kept for the whole read, so their total is capped.
        let name = "f".repeat(MAX_STRING_BYTES);
        let count = MAX_RETAINED_BYTES / MAX_STRING_BYTES + 1;
        let folders: Vec<_> = (0..count)
            .map(|i| format!(r#"{{"id": "{i}", "name": "{name}"}}"#))
            .collect();
        let document = format!(r#"{{"folders": [{}], "items": []}}"#, folders.join(","));
        assert!(rejected(&document).contains("metadata exceeds"));
        let document = format!(
            r#"{{"folders": [{}], "items": []}}"#,
            folders[..count - 1].join(",")
        );
        assert_eq!(
            outline(&document, "t.json").unwrap().folders.len(),
            count - 1
        );
    }

    #[test]
    fn root_facts_are_found_wherever_they_appear() {
        let outline = outline(
            r#"{"items": [{"folderId": "f"}], "folders": [{"id": "f", "name": "Work"}, {"id": 1}],
                "passwordProtected": true, "format": "x", "version": 1, "exported_at": "now"}"#,
            "t.json",
        )
        .unwrap();
        assert_eq!(outline.items, Some(true));
        assert!(outline.encrypted);
        assert_eq!(outline.folders.len(), 1);
        assert_eq!(outline.format.as_deref(), Some("x"));
        assert_eq!(outline.version, Some(1));
        assert!(outline.exported_at);
    }

    #[test]
    fn items_stream_one_record_at_a_time_and_conversion_errors_stop_the_read() {
        let mut seen = Vec::new();
        let result = for_each_item(
            r#"{"x": [1], "items": [{"n": 1}, {"n": 2}, {"n": 3}]}"#,
            "t.json",
            |record| {
                seen.push(record["n"].as_u64().unwrap());
                if seen.len() == 2 {
                    Err("stop".into())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(result.unwrap_err(), "stop");
        assert_eq!(seen, [1, 2]);
    }
}
