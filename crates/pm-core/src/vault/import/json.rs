//! Bounded, streaming reading of JSON imports.
//!
//! An import is read twice, and never as one document tree:
//!
//! 1. [`outline`] checks every budget below without building anything (it
//!    allocates only for the few root properties it keeps), and collects the
//!    root facts conversion depends on wherever they appear in the file: the
//!    portable format and version, Bitwarden's encryption flags and folders.
//! 2. [`Outline::for_each_item`] streams the items again, decoding each record
//!    straight into the caller's type and handing it over to convert before the
//!    next is read. [`Outline::for_each_record`] instead hands over each
//!    record's text, found by walking the accepted text's structure.
//!
//! Every limit is checked in pass 1, before pass 2 allocates anything, so a
//! small file (a million `{}`, a deep nest, one huge string) cannot demand
//! memory out of proportion to what an import may legitimately produce. Pass 2
//! reads only text pass 1 accepted (it is a method of the [`Outline`] that
//! pass 1 returns for that text), so every value it can build is within those
//! budgets and it repeats none of the checks. Repeated properties are rejected
//! at every level, in pass 1, rather than silently resolved; each object
//! remembers its first few property names, then only hashes of them.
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

/// Objects up to this many properties compare their names directly. Real
/// records stay below it: a portable item has 18 properties.
const FEW_NAMES: usize = 32;

/// The property names of one object, to find a repeat. Names that borrow the
/// document (any without escapes) are compared as they are while the object
/// is small, each only after a cheap [`fingerprint`] matches; past that, or
/// once a name needs unescaping, every name is kept as a randomly keyed hash.
struct Names<'de> {
    fingerprints: [u64; FEW_NAMES],
    few: [&'de str; FEW_NAMES],
    len: usize,
    hashes: Option<HashSet<u64>>,
}

/// A name's length and first bytes: names that differ in either never need
/// comparing in full.
fn fingerprint(name: &str) -> u64 {
    let bytes = name.as_bytes();
    let mut prefix = [0; 8];
    let shown = bytes.len().min(7);
    prefix[..shown].copy_from_slice(&bytes[..shown]);
    u64::from_le_bytes(prefix) ^ ((bytes.len() as u64) << 56)
}

impl<'de> Names<'de> {
    fn new() -> Self {
        Self {
            fingerprints: [0; FEW_NAMES],
            few: [""; FEW_NAMES],
            len: 0,
            hashes: None,
        }
    }
    /// Names seen so far.
    fn count(&self) -> usize {
        self.hashes.as_ref().map_or(self.len, HashSet::len)
    }
    /// Record a name borrowed from the document; `false` if it repeats one.
    fn insert_borrowed(&mut self, name: &'de str, keys: &RandomState) -> bool {
        if self.hashes.is_none() && self.len < FEW_NAMES {
            let print = fingerprint(name);
            if self.fingerprints[..self.len]
                .iter()
                .zip(&self.few)
                .any(|(&other, &earlier)| other == print && earlier == name)
            {
                return false;
            }
            self.fingerprints[self.len] = print;
            self.few[self.len] = name;
            self.len += 1;
            return true;
        }
        self.insert_hashed(name, keys)
    }
    /// Record any name by its hash; `false` if it repeats one.
    fn insert_hashed(&mut self, name: &str, keys: &RandomState) -> bool {
        let few = &self.few[..self.len];
        self.hashes
            .get_or_insert_with(|| few.iter().map(|&name| keys.hash_one(name)).collect())
            .insert(keys.hash_one(name))
    }
}

/// One more nesting level below `depth`, unless that passes [`MAX_DEPTH`].
fn deeper<E: de::Error>(limits: &Limits, depth: usize) -> Result<usize, E> {
    if depth >= MAX_DEPTH {
        return Err(limits.fail(format!("import JSON nests more than {MAX_DEPTH} levels")));
    }
    Ok(depth + 1)
}

/// One JSON value within a record, checked against the budgets and not kept:
/// how every item is read in pass 1.
#[derive(Clone, Copy)]
struct Check<'a> {
    limits: &'a Limits,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Check<'_> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Check<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.limits.value()
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.limits.value()
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.limits.value()
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.limits.value()
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.limits.value()?;
        self.limits.text(value)
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.limits.value()
    }
    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.limits.value()
    }
    fn visit_some<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.deserialize(deserializer)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.limits.value()?;
        let child = Check {
            depth: deeper(self.limits, self.depth)?,
            ..self
        };
        while seq.next_element_seed(child)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.limits.value()?;
        let child = Check {
            depth: deeper(self.limits, self.depth)?,
            ..self
        };
        let mut names = Names::new();
        while map
            .next_key_seed(Key {
                limits: self.limits,
                build: false,
                names: &mut names,
            })?
            .is_some()
        {
            map.next_value_seed(child)?;
        }
        Ok(())
    }
}

/// One JSON value of the root metadata pass 1 keeps (folders, format,
/// version…), checked against the budgets and built.
#[derive(Clone, Copy)]
struct Node<'a> {
    limits: &'a Limits,
    depth: usize,
}

impl Node<'_> {
    fn child<E: de::Error>(self) -> Result<Self, E> {
        Ok(Self {
            depth: deeper(self.limits, self.depth)?,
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
        Ok(Value::String(value.to_owned()))
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        let mut value = Zeroizing::new(value);
        self.limits.value()?;
        self.limits.text(&value)?;
        Ok(Value::String(std::mem::take(&mut *value)))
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
            if let Value::Array(values) = &mut array.0 {
                values.push(value);
            }
        }
        Ok(array.take())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.limits.value()?;
        let child = self.child()?;
        let mut object = SensitiveJson(Value::Object(Map::new()));
        let mut names = Names::new();
        while let Some(key) = map.next_key_seed(Key {
            limits: self.limits,
            build: true,
            names: &mut names,
        })? {
            let value = map.next_value_seed(child)?;
            if let Value::Object(values) = &mut object.0 {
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

/// A property name, checked before it is copied (and only copied when
/// `build`). `names` holds the object's earlier names, which is how a repeat
/// is found whether or not the object is being built.
struct Key<'a, 'n, 'de> {
    limits: &'a Limits,
    build: bool,
    names: &'n mut Names<'de>,
}

impl Key<'_, '_, '_> {
    fn checked<E: de::Error>(&self, key: &str, repeated: bool) -> Result<String, E> {
        if repeated {
            return Err(self.limits.fail(duplicate(key)));
        }
        Ok(if self.build {
            key.to_owned()
        } else {
            String::new()
        })
    }
    fn length<E: de::Error>(&self, key: &str) -> Result<(), E> {
        if key.len() > MAX_KEY_BYTES {
            return Err(self.limits.fail(format!(
                "an import property name exceeds {MAX_KEY_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Key<'_, '_, 'de> {
    type Value = String;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Key<'_, '_, 'de> {
    type Value = String;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a property name")
    }
    fn visit_borrowed_str<E: de::Error>(self, key: &'de str) -> Result<String, E> {
        self.length(key)?;
        let repeated = !self.names.insert_borrowed(key, &self.limits.names);
        self.checked(key, repeated)
    }
    /// A name that needed unescaping, so it lives only for this call.
    fn visit_str<E: de::Error>(self, key: &str) -> Result<String, E> {
        self.length(key)?;
        let repeated = !self.names.insert_hashed(key, &self.limits.names);
        self.checked(key, repeated)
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

/// One element of a [`Records`] list: built when `build`, otherwise only
/// checked (and `null`).
struct Element<'a> {
    limits: &'a Limits,
    depth: usize,
    build: bool,
    count: &'a Cell<usize>,
}

impl<'de> DeserializeSeed<'de> for Element<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        let count = self.count.get() + 1;
        if count > MAX_IMPORT_ITEMS {
            return Err(self.limits.fail(too_many_items()));
        }
        self.count.set(count);
        self.limits.start_record();
        let (limits, depth) = (self.limits, self.depth);
        if self.build {
            Node { limits, depth }.deserialize(deserializer)
        } else {
            Check { limits, depth }
                .deserialize(deserializer)
                .map(|()| Value::Null)
        }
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
    fn single(&self) -> Check<'_> {
        self.limits.start_record();
        Check {
            limits: self.limits,
            depth: self.depth.saturating_sub(1),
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
            limits: self.limits,
            depth: self.depth,
            build: self.build,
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
        self.single().visit_map(map)
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> Result<(), E> {
        self.single().visit_bool(value)
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<(), E> {
        self.single().visit_i64(value)
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<(), E> {
        self.single().visit_u64(value)
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<(), E> {
        self.single().visit_f64(value)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
        self.single().visit_str(value)
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
}

/// Root facts collected by [`outline`], for the text it accepted.
#[derive(Default)]
pub(super) struct Outline<'a> {
    /// The text pass 1 checked; pass 2 reads only this.
    contents: &'a str,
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

struct OutlineVisitor<'a, 'c> {
    limits: &'a Limits,
    outline: &'a mut Outline<'c>,
}

impl<'de> Visitor<'de> for OutlineVisitor<'_, '_> {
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
        let root = Node { limits, depth: 0 };
        // Names are copied one at a time to be matched; none is kept.
        let mut names = Names::new();
        while let Some(key) = map.next_key_seed(Key {
            limits,
            build: true,
            names: &mut names,
        })? {
            if names.count() > MAX_ROOT_PROPERTIES {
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
pub(super) fn outline<'a>(contents: &'a str, path: &str) -> Result<Outline<'a>, String> {
    let limits = Limits::new();
    let mut outline = Outline {
        contents,
        ..Outline::default()
    };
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

/// Pass 2 state: decodes each item as `T` and hands it to `each`.
struct ItemsVisitor<'f, T> {
    /// What `each` or a decoding failure reported, in place of the parser's
    /// positional error.
    failure: &'f RefCell<Option<String>>,
    describe: &'f dyn Fn(usize, &str) -> String,
    each: &'f mut dyn FnMut(T) -> Result<(), String>,
}

impl<T> ItemsVisitor<'_, T> {
    fn fail<E: de::Error>(&self, message: String) -> E {
        self.failure.borrow_mut().get_or_insert(message);
        E::custom("import rejected")
    }
}

/// Whether a root property name is `items`, without copying it.
struct IsItems;

impl<'de> DeserializeSeed<'de> for IsItems {
    type Value = bool;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for IsItems {
    type Value = bool;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a property name")
    }
    fn visit_str<E: de::Error>(self, key: &str) -> Result<bool, E> {
        Ok(key == "items")
    }
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for ItemsVisitor<'_, T> {
    type Value = ();
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for ItemsVisitor<'_, T> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an import document")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut index = 0;
        loop {
            index += 1;
            let item = match seq.next_element::<T>() {
                Ok(Some(item)) => item,
                Ok(None) => return Ok(()),
                // Pass 1 accepted this record's syntax and size, so the error
                // is its shape (a missing field, a wrong type).
                Err(error) => {
                    return Err(self.fail((self.describe)(index, &error.to_string())));
                }
            };
            (self.each)(item).map_err(|message| self.fail::<A::Error>(message))?;
        }
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        // Pass 1 rejected repeated properties, so `items` occurs once.
        let mut items = Some(self);
        while let Some(is_items) = map.next_key_seed(IsItems)? {
            if is_items && let Some(visitor) = items.take() {
                map.next_value_seed(visitor)?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl<'a> Outline<'a> {
    /// Pass 2: stream the items (the root array, or the root object's
    /// `items`), decoding one record at a time straight into `T` and handing
    /// it to `each` before the next is read. A record that does not decode is
    /// reported by `describe` (with its 1-based position); an error from
    /// `each` stops the read and is returned as is.
    pub(super) fn for_each_item<T: Deserialize<'a>>(
        &self,
        path: &str,
        describe: &dyn Fn(usize, &str) -> String,
        mut each: impl FnMut(T) -> Result<(), String>,
    ) -> Result<(), String> {
        let failure = RefCell::new(None);
        let mut deserializer = serde_json::Deserializer::from_str(self.contents);
        de::Deserializer::deserialize_any(
            &mut deserializer,
            ItemsVisitor {
                failure: &failure,
                describe,
                each: &mut each,
            },
        )
        .map_err(|error| {
            failure
                .take()
                .unwrap_or_else(|| format!("invalid JSON in {path:?}: {error}"))
        })
    }

    /// Pass 2 for records converted from their text: hand `each` the text of
    /// every item in turn (the root array's elements, or the root object's
    /// `items`) before the next is read. It walks the accepted text by its
    /// structure rather than through serde_json's `RawValue`, whose crate
    /// feature would change how every `Value` in the build reads an object
    /// keyed by its private marker, and would refuse records that hold one.
    pub(super) fn for_each_record(
        &self,
        path: &str,
        mut each: impl FnMut(&'a str) -> Result<(), String>,
    ) -> Result<(), String> {
        let invalid = || format!("invalid JSON in {path:?}");
        let text = |start, end| self.contents.get(start..end).ok_or_else(invalid);
        let mut scan = Scan {
            text: self.contents.as_bytes(),
            at: 0,
        };
        scan.space();
        if scan.eat(b'{') {
            // Pass 1 rejected repeated properties, so `items` occurs once.
            loop {
                scan.space();
                if scan.peek() != Some(b'"') {
                    return Ok(());
                }
                let start = scan.at;
                scan.string().ok_or_else(invalid)?;
                let name = text(start, scan.at)?;
                let is_items = IsItems
                    .deserialize(&mut serde_json::Deserializer::from_str(name))
                    .map_err(|_| invalid())?;
                scan.space();
                if !scan.eat(b':') {
                    return Err(invalid());
                }
                scan.space();
                if is_items {
                    break;
                }
                scan.value().ok_or_else(invalid)?;
                scan.space();
                if !scan.eat(b',') {
                    return Ok(());
                }
            }
        }
        if !scan.eat(b'[') {
            return Err(invalid());
        }
        scan.space();
        if scan.eat(b']') {
            return Ok(());
        }
        loop {
            scan.space();
            let start = scan.at;
            scan.value().ok_or_else(invalid)?;
            each(text(start, scan.at)?)?;
            scan.space();
            if scan.eat(b']') {
                return Ok(());
            }
            if !scan.eat(b',') {
                return Err(invalid());
            }
        }
    }
}

/// A cursor over text that pass 1 accepted as JSON. Each step still returns
/// `None` on anything malformed instead of assuming it cannot happen.
struct Scan<'t> {
    text: &'t [u8],
    at: usize,
}

impl Scan<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let hit = self.peek() == Some(byte);
        self.at += usize::from(hit);
        hit
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// Step past one string, from its opening quote.
    fn string(&mut self) -> Option<()> {
        self.at += 1;
        loop {
            self.at += memchr::memchr2(b'"', b'\\', self.text.get(self.at..)?)?;
            if self.text[self.at] == b'"' {
                self.at += 1;
                return Some(());
            }
            // A backslash and the byte it escapes (`\"`, `\\`, `\u`…).
            self.at += 2;
        }
    }

    /// Step past one value. Brackets inside strings are skipped with them.
    fn value(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' => self.string(),
            b'{' | b'[' => {
                let mut depth = 0usize;
                loop {
                    match self.peek()? {
                        b'"' => {
                            self.string()?;
                            continue;
                        }
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                self.at += 1;
                                return Some(());
                            }
                        }
                        _ => {}
                    }
                    self.at += 1;
                }
            }
            _ => {
                let rest = self.text.get(self.at..)?;
                let len = rest
                    .iter()
                    .position(|b| matches!(b, b',' | b']' | b'}' | b' ' | b'\t' | b'\n' | b'\r'))
                    .unwrap_or(rest.len());
                self.at += len;
                (len > 0).then_some(())
            }
        }
    }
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
        // Escaped names are compared unescaped, whether the object is small
        // (names compared directly) or large (hashed).
        let fields =
            |count: usize| -> String { (0..count).map(|i| format!(r#""f{i}": 0, "#)).collect() };
        for count in [0, 3, FEW_NAMES - 1, FEW_NAMES, FEW_NAMES + 5] {
            for (first, second) in [("a", "\\u0061"), ("\\u0061", "a"), ("\\u0061", "\\u0061")] {
                let document = format!(r#"[{{"{first}": 1, {}"{second}": 2}}]"#, fields(count));
                let error = rejected(&document);
                assert!(error.contains("repeats the JSON property \"a\""), "{error}");
                let late = format!(r#"[{{{}"{first}": 1, "{second}": 2}}]"#, fields(count));
                assert!(rejected(&late).contains("repeats"), "{late}");
            }
            let distinct = format!(r#"[{{"a": 1, {}"\\u0062": 2}}]"#, fields(count));
            assert!(outline(&distinct, "t.json").is_ok(), "{distinct}");
        }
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

    /// Every budget holds through the whole import, pass 2's typed decoding
    /// included: a portable export exactly at a limit imports, and one value,
    /// byte or level past it is rejected.
    #[test]
    fn limits_trip_exactly_at_their_boundaries_through_the_whole_import() {
        let export = |root: &str, item: &str| {
            format!(
                r#"{{"format": "{PORTABLE_FORMAT}", "version": {PORTABLE_VERSION},
                    "exported_at": "2026-01-01T00:00:00Z"{root}, "items": [{{"id": 1,
                    "name": "n", "password": "p", "created": "2026-01-01T00:00:00Z",
                    "modified": "2026-01-01T00:00:00Z", "type": "login", "additional_urls": [],
                    "custom_fields": [], "password_history": []{item}}}]}}"#
            )
        };
        let portable = |item: &str| export("", item);
        let imports = |document: &str| match import_json(document, "t.json") {
            Ok(items) => items.len(),
            Err(error) => panic!("rejected at the limit: {error}"),
        };
        let rejects = |document: &str, expected: &str| {
            let error = import_json(document, "t.json").err().unwrap_or_default();
            assert!(error.contains(expected), "{expected}: {error}");
        };
        assert_eq!(imports(&portable("")), 1);

        let string = |bytes: usize| portable(&format!(r#", "x": "{}""#, "s".repeat(bytes)));
        assert_eq!(imports(&string(MAX_STRING_BYTES)), 1);
        rejects(&string(MAX_STRING_BYTES + 1), "string exceeds");

        let key = |bytes: usize| portable(&format!(r#", "{}": 0"#, "k".repeat(bytes)));
        assert_eq!(imports(&key(MAX_KEY_BYTES)), 1);
        rejects(&key(MAX_KEY_BYTES + 1), "property name exceeds");

        // The item is level 2, so its property values start at level 3.
        let nested = |levels: usize| {
            portable(&format!(
                r#", "x": {}{}"#,
                "[".repeat(levels),
                "]".repeat(levels)
            ))
        };
        assert_eq!(imports(&nested(MAX_DEPTH - 3)), 1);
        rejects(&nested(MAX_DEPTH - 2), "nests more than");

        // Pad the item with an array, which counts itself and its elements.
        fn values(value: &Value) -> usize {
            1 + match value {
                Value::Array(elements) => elements.iter().map(values).sum(),
                Value::Object(map) => map.values().map(values).sum(),
                _ => 0,
            }
        }
        let plain: Value = serde_json::from_str(&portable("")).unwrap();
        let room = MAX_RECORD_VALUES - values(&plain["items"][0]) - 1;
        let padded =
            |zeros: usize| portable(&format!(r#", "x": [{}]"#, vec!["0"; zeros].join(",")));
        assert_eq!(imports(&padded(room)), 1);
        rejects(&padded(room + 1), "JSON values");

        // Four root properties are the export's own.
        let root = |extra: usize| {
            let extra: String = (0..extra).map(|i| format!(r#", "r{i}": 0"#)).collect();
            export(&extra, "")
        };
        assert_eq!(imports(&root(MAX_ROOT_PROPERTIES - 4)), 1);
        rejects(&root(MAX_ROOT_PROPERTIES - 3), "top-level properties");

        let items = |count: usize| format!(r#"{{"items": [{}]}}"#, vec!["{}"; count].join(","));
        assert_eq!(imports(&items(MAX_IMPORT_ITEMS)), 0);
        rejects(&items(MAX_IMPORT_ITEMS + 1), &too_many_items());

        // Repeats, plain or escaped, among the decoded fields or not.
        for item in [
            r#", "name": "m""#,
            r#", "n\u0061me": "m""#,
            r#", "x": 0, "x": 1"#,
        ] {
            rejects(&portable(item), "repeats the JSON property");
        }
    }

    #[derive(serde::Deserialize)]
    struct Record {
        n: u64,
    }

    #[test]
    fn items_stream_one_record_at_a_time_and_conversion_errors_stop_the_read() {
        let document = r#"{"x": [1], "items": [{"n": 1}, {"n": 2}, {"n": 3}], "y": {}}"#;
        let outline = outline(document, "t.json").unwrap();
        let describe = |index: usize, error: &str| format!("item {index}: {error}");
        let mut seen = Vec::new();
        let result = outline.for_each_item("t.json", &describe, |record: Record| {
            seen.push(record.n);
            if seen.len() == 2 {
                Err("stop".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err(), "stop");
        assert_eq!(seen, [1, 2]);
        // Properties after the items are read past; a record that does not
        // decode is reported with its position.
        seen.clear();
        assert!(
            outline
                .for_each_item("t.json", &describe, |record: Record| {
                    seen.push(record.n);
                    Ok(())
                })
                .is_ok()
        );
        assert_eq!(seen, [1, 2, 3]);
        let outline = super::outline(r#"[{"n": 1}, {"n": "two"}]"#, "t.json").unwrap();
        let error = outline
            .for_each_item("t.json", &describe, |_: Record| Ok(()))
            .unwrap_err();
        assert!(error.starts_with("item 2: invalid type"), "{error}");
    }

    /// The records `for_each_record` finds, each checked to be trimmed text.
    fn records(document: &str) -> Vec<Value> {
        let mut found = Vec::new();
        super::outline(document, "t.json")
            .unwrap()
            .for_each_record("t.json", |record| {
                assert_eq!(record, record.trim(), "{document}");
                found.push(serde_json::from_str(record).unwrap());
                Ok(())
            })
            .unwrap();
        found
    }

    /// What serde reads as the items of `document`.
    fn serde_items(document: &str) -> Vec<Value> {
        let root: Value = serde_json::from_str(document).unwrap();
        let items = root.get("items").unwrap_or(&root);
        items.as_array().unwrap().clone()
    }

    #[test]
    fn records_are_found_by_structure_exactly_as_serde_reads_them() {
        for document in [
            "[]",
            " [ ] ",
            r#"{"items":[]}"#,
            r#"{"folders":[],"items":[1]}"#,
            r#"[{"a":"]}\"[{","b":[1,{"c":"\\"}],"d":-1.5e3},"x\\\"y",true,null,0,{},[[]]]"#,
            r#"{"meta":{"items":[9]},"it\u0065ms":[{"name":"q"}],"after":"]"}"#,
            "\n\t{ \"items\" :\r\n [ {\"k\" : [ ] } , \"s\" , 12 ]\n}\n",
            r#"[{"$serde_json::private::RawValue":"1"},{"$serde_json::private::Number":"1"}]"#,
        ] {
            assert_eq!(records(document), serde_items(document), "{document}");
        }

        // Generated documents: strings full of quotes, escapes and brackets,
        // nested containers, compact and pretty layouts.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        fn value(next: &mut dyn FnMut(u64) -> u64, depth: u32) -> Value {
            const PIECES: [&str; 12] = [
                "\"", "\\", "[", "]", "{", "}", ",", ":", "a", "é", " ", "\u{1}",
            ];
            match next(if depth > 3 { 5 } else { 7 }) {
                0 => Value::Null,
                1 => Value::Bool(next(2) == 0),
                2 => serde_json::json!(next(1000) as i64 - 500),
                3 | 4 => Value::String(
                    (0..next(8))
                        .map(|_| PIECES[next(PIECES.len() as u64) as usize])
                        .collect(),
                ),
                5 => Value::Array((0..next(4)).map(|_| value(next, depth + 1)).collect()),
                _ => Value::Object(
                    (0..next(4))
                        .map(|n| {
                            (
                                format!("{n}{}", PIECES[next(8) as usize]),
                                value(next, depth + 1),
                            )
                        })
                        .collect(),
                ),
            }
        }
        for case in 0..2_000 {
            let items: Vec<Value> = (0..next(5)).map(|_| value(&mut next, 0)).collect();
            let root = if case % 2 == 0 {
                Value::Array(items)
            } else {
                serde_json::json!({ "before": value(&mut next, 1), "items": items, "after": "]" })
            };
            let document = if next(2) == 0 {
                root.to_string()
            } else {
                serde_json::to_string_pretty(&root).unwrap()
            };
            assert_eq!(records(&document), serde_items(&document), "{document}");
        }
    }

    #[test]
    fn records_stream_one_at_a_time_and_an_error_stops_the_read() {
        let outline = super::outline(r#"[1, 2, 3]"#, "t.json").unwrap();
        let mut seen = Vec::new();
        let error = outline
            .for_each_record("t.json", |record| {
                seen.push(record);
                if record == "2" {
                    Err("stop".into())
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!((error.as_str(), seen), ("stop", vec!["1", "2"]));
    }
}
