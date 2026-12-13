use super::*;
impl Vault {
    pub(super) fn apply_list_options<'a>(
        &'a self,
        mut items: Vec<&'a Item>,
        options: &ListOptions,
    ) -> Vec<&'a Item> {
        let now = crate::clock::now();
        items.retain(|item| {
            item.matches_list_metadata(options)
                && (!options.weak
                    || (!item.entry.password.is_empty()
                        && (options.kind.is_some()
                            || ItemKind::PASSWORD_KINDS.contains(&item.metadata.kind))
                        && item.password_score() <= zxcvbn::Score::Two))
                && options
                    .stale_days
                    .is_none_or(|days| password_is_stale_at(item.password_changed(), days, now))
        });
        match options.sort {
            SortField::Id => {} // Search already traverses stable ID order.
            // Walk the cached whole-vault order when it exists or when most
            // items match; a selective search sorts only its own matches.
            SortField::Name
                if items.len() >= 128
                    && (self.has_ordered_ids(SortField::Name)
                        || items.len() >= self.data.items.len().div_ceil(2)) =>
            {
                let wanted: HashSet<_> = items.iter().map(|item| item.entry.id).collect();
                let ordered: Vec<_> = self
                    .ordered_ids(SortField::Name)
                    .iter()
                    .filter(|id| wanted.contains(id))
                    .filter_map(|id| self.item(*id))
                    .collect();
                // An order missing a match is stale: sort directly instead.
                if ordered.len() == items.len() {
                    items = ordered;
                } else {
                    list_cache::sort_items(&mut items, SortField::Name);
                }
            }
            sort => list_cache::sort_items(&mut items, sort),
        }
        if options.descending {
            items.reverse();
        }
        items
    }
    pub(super) fn search_items(&self, filter: &SearchFilter) -> Vec<&Item> {
        let lower = |value: Option<&str>| value.map(|v| Zeroizing::new(v.to_lowercase()));
        let query = lower(filter.query.as_deref());
        let name = lower(filter.name.as_deref());
        let username = lower(filter.username.as_deref());
        let url = lower(filter.url.as_deref());
        let notes = lower(filter.notes.as_ref().map(SecretString::expose));
        let metadata_filter = filter.list.kind.is_some()
            || filter.list.favorite.is_some()
            || !filter.list.tags.is_empty()
            || filter.list.has_totp.is_some();
        if !metadata_filter
            && query.is_none()
            && username.is_none()
            && url.is_none()
            && notes.is_none()
        {
            return match name.as_ref() {
                Some(needle) => {
                    let finder = memchr::memmem::Finder::new(needle.as_bytes());
                    self.column_hits(&finder, false)
                        .into_iter()
                        .filter_map(|id| self.item(id))
                        .collect()
                }
                None => self.active_items().collect(),
            };
        }
        // Prepare each query once and borrow its wiped normalized text. Reuse
        // the SIMD-capable searcher across every item and field in this scan.
        fn prepare(value: &Option<Zeroizing<String>>) -> Option<memchr::memmem::Finder<'_>> {
            value
                .as_ref()
                .map(|v| memchr::memmem::Finder::new(v.as_bytes()))
        }
        let query = prepare(&query);
        let name = prepare(&name);
        let username = prepare(&username);
        let url = prepare(&url);
        let notes = prepare(&notes);
        // Name and general-query metadata are each scanned once, over every
        // item's values in one buffer; notes are still searched per item.
        // Kind, favorite, tag, and code filters reject items first instead, so
        // those searches never index the items they skip.
        let name_hits = (!metadata_filter)
            .then(|| name.as_ref().map(|finder| self.column_hits(finder, false)))
            .flatten();
        let query_hits = (!metadata_filter)
            .then(|| {
                query
                    .as_ref()
                    .filter(|q| q.needle().len() > 1)
                    .map(|finder| self.column_hits(finder, true))
            })
            .flatten();
        // Columns already answered these constraints. Materialize individual
        // normalized fields only for constraints without a column answer.
        let metadata_needed = (query.is_some() && query_hits.is_none())
            || (name.is_some() && name_hits.is_none())
            || username.is_some()
            || url.is_some();
        // Hits and items are both in ID order: one forward cursor per column
        // answers each membership check in amortized constant time.
        let cursors = [std::cell::Cell::new(0), std::cell::Cell::new(0)];
        self.active_items()
            .filter(|item| {
                if !item.matches_list_metadata(&filter.list) {
                    return false;
                }
                let column_hit = |hits: &Option<Vec<usize>>| {
                    let cursor = &cursors[usize::from(std::ptr::eq(hits, &query_hits))];
                    hits.as_ref().map(|hits| {
                        let mut at = cursor.get();
                        while hits.get(at).is_some_and(|&hit| hit < item.entry.id) {
                            at += 1;
                        }
                        cursor.set(at);
                        hits.get(at) == Some(&item.entry.id)
                    })
                };
                let metadata = metadata_needed.then(|| item.search_metadata());
                let contains =
                    |value: Option<&str>, needle: &Option<memchr::memmem::Finder<'_>>| {
                        needle
                            .as_ref()
                            .is_none_or(|n| value.is_some_and(|v| n.find(v.as_bytes()).is_some()))
                    };
                let normalized_notes = std::cell::OnceCell::new();
                let notes_match = |needle: &memchr::memmem::Finder<'_>| {
                    let Some(notes) = item.entry.notes.as_ref() else {
                        return false;
                    };
                    let text = notes.expose();
                    if let Some(found) = ascii_notes_match(text, needle.needle()) {
                        return found;
                    }
                    let normalized =
                        normalized_notes.get_or_init(|| Zeroizing::new(text.to_lowercase()));
                    needle.find(normalized.as_bytes()).is_some()
                };
                // Reject cheap field constraints before scanning notes.
                column_hit(&name_hits)
                    .unwrap_or_else(|| metadata.is_none_or(|m| contains(Some(&m.name), &name)))
                    && metadata.is_none_or(|m| {
                        contains(m.username.as_deref().map(String::as_str), &username)
                            && url.as_ref().is_none_or(|q| {
                                m.urls.iter().any(|v| q.find(v.as_bytes()).is_some())
                            })
                    })
                    && query.as_ref().is_none_or(|q| {
                        column_hit(&query_hits)
                            .unwrap_or_else(|| metadata.is_some_and(|m| m.matches_public(q)))
                            || notes_match(q)
                    })
                    && notes.as_ref().is_none_or(notes_match)
            })
            .collect()
    }
    pub fn get_secret(&self, target: &Target) -> Result<Zeroizing<String>, VaultError> {
        Ok(Zeroizing::new(
            self.require_target(target)?
                .entry
                .password
                .expose()
                .to_owned(),
        ))
    }
    pub fn get_custom_field(
        &self,
        target: &Target,
        name: &str,
    ) -> Result<Zeroizing<String>, VaultError> {
        self.require_target(target)?
            .metadata
            .custom_fields
            .iter()
            .filter(|f| !item_rules::is_reserved_field(&f.name))
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .map(|f| Zeroizing::new(f.value.expose().to_owned()))
            .ok_or_else(|| VaultError::NotFound("custom field not found".into()))
    }
    pub fn target_revision(&self, target: &Target) -> Option<u64> {
        self.target_item(target).map(|item| item.revision)
    }
}

// Only normalized metadata is retained. Notes and secret field values are never
// indexed; even the metadata index is wiped when an item changes or locks.
#[derive(Default)]
pub(super) struct CachedSearch(pub ItemSearch);
#[derive(Default)]
pub(super) struct ItemSearch {
    metadata: std::sync::OnceLock<Box<SearchMetadata>>,
    name: std::sync::OnceLock<Zeroizing<String>>,
}
impl ItemSearch {
    /// The full normalized metadata, if computed (the name alone may be).
    #[cfg(test)]
    pub fn get(&self) -> Option<&SearchMetadata> {
        self.metadata.get().map(Box::as_ref)
    }
    pub fn take(&mut self) {
        self.metadata.take();
        self.name.take();
    }
}
// Staged mutations don't need copies of the normalized index they invalidate.
impl Clone for CachedSearch {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl std::fmt::Debug for CachedSearch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedSearch(<redacted>)")
    }
}
impl PartialEq for CachedSearch {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
#[derive(Clone)]
pub(super) struct SearchMetadata {
    pub(super) name: Zeroizing<String>,
    username: Option<Zeroizing<String>>,
    urls: Vec<Zeroizing<String>>,
    tags: Vec<Zeroizing<String>>,
    fields: Vec<(Zeroizing<String>, Option<Zeroizing<String>>)>,
}
impl Item {
    /// Borrow searchable values without populating a second per-item index.
    /// Notes and secret custom-field values remain outside the column cache.
    fn public_search_values(&self, mut each: impl FnMut(&str)) {
        each(&self.entry.name);
        if let Some(username) = &self.entry.username {
            each(username);
        }
        for value in self
            .urls()
            .chain(self.metadata.tags.iter().map(String::as_str))
        {
            each(value);
        }
        for field in &self.metadata.custom_fields {
            each(&field.name);
            if !field.secret {
                each(field.value.expose());
            }
        }
    }
    pub(super) fn search_name(&self) -> &str {
        self.search
            .0
            .name
            .get_or_init(|| Zeroizing::new(self.entry.name.to_lowercase()))
    }
    /// Lowercased searchable fields, computed once until the item changes.
    pub(super) fn search_metadata(&self) -> &SearchMetadata {
        self.search
            .0
            .metadata
            .get_or_init(|| Box::new(SearchMetadata::new(self)))
    }
}
impl SearchMetadata {
    fn new(item: &Item) -> Self {
        let lower = |v: &str| Zeroizing::new(v.to_lowercase());
        Self {
            name: Zeroizing::new(item.search_name().to_owned()),
            username: item.entry.username.as_deref().map(lower),
            urls: item.urls().map(lower).collect(),
            tags: item.metadata.tags.iter().map(|t| lower(t)).collect(),
            fields: item
                .metadata
                .custom_fields
                .iter()
                .map(|f| (lower(&f.name), (!f.secret).then(|| lower(&f.value))))
                .collect(),
        }
    }
    /// Whether any public value contains the needle, stopping at the first.
    fn matches_public(&self, finder: &memchr::memmem::Finder<'_>) -> bool {
        let q = |v: &str| finder.find(v.as_bytes()).is_some();
        q(&self.name)
            || self.username.as_deref().is_some_and(|v| q(v))
            || self.urls.iter().chain(&self.tags).any(|v| q(v))
            || self
                .fields
                .iter()
                .any(|(name, value)| q(name) || value.as_deref().is_some_and(|v| q(v)))
    }
}

/// The cached metadata of every active item, one buffer per searchable column,
/// so a single SIMD search scans one long haystack instead of restarting for
/// each short value. Holds the same normalized public metadata as each item's
/// `CachedSearch`, never notes or secret values, and is wiped with the vault.
#[derive(Default)]
pub(super) struct CachedColumns(pub std::sync::OnceLock<ReadIndexes>);
/// Runtime-only indexes live under the existing wiped session owner. Staged
/// overlays and clones start empty; full replacement and lock drop all indexes.
/// Committed overlays update them by changed ID (`CachedColumns::changed`).
#[derive(Default)]
pub(super) struct ReadIndexes {
    /// The item-map length the indexes describe. A mutation that bypasses
    /// the update hooks and changes the length resets every index (O(1)).
    items: std::sync::atomic::AtomicUsize,
    search: std::sync::Mutex<SearchColumns>,
    pub browser: std::sync::Mutex<Option<browser::OriginIndex>>,
    pub lists: std::sync::Mutex<list_cache::ListIndexes>,
    pub audit: std::sync::Mutex<audit::AuditCache>,
}
pub(super) fn cache_lock<T: Default>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| {
        let mut cache = poison.into_inner();
        *cache = T::default();
        cache
    })
}
impl ReadIndexes {
    fn reset(&self, items: usize) {
        *cache_lock(&self.search) = SearchColumns::default();
        *cache_lock(&self.browser) = None;
        *cache_lock(&self.lists) = list_cache::ListIndexes::default();
        *cache_lock(&self.audit) = audit::AuditCache::default();
        self.items
            .store(items, std::sync::atomic::Ordering::Release);
    }
}
impl Vault {
    /// The session's read indexes, reset if the item map visibly changed
    /// without passing through `item_mut` or a committed transaction.
    pub(super) fn read_indexes(&self) -> &ReadIndexes {
        let items = self.data.items.len();
        let indexes = self.data.search_columns.0.get_or_init(|| ReadIndexes {
            items: items.into(),
            ..Default::default()
        });
        if indexes.items.load(std::sync::atomic::Ordering::Acquire) != items {
            indexes.reset(items);
        }
        indexes
    }
}
impl CachedColumns {
    /// Apply a committed overlay before it is adopted: `old` is the live map,
    /// `selected` the IDs the transaction replaces or removes, and `new` the
    /// staged items. Only changed IDs are reindexed.
    pub fn changed(
        &self,
        old: &BTreeMap<ItemId, Item>,
        selected: &HashSet<ItemId>,
        new: &BTreeMap<ItemId, Item>,
    ) {
        let Some(indexes) = self.0.get() else { return };
        if indexes.items.load(std::sync::atomic::Ordering::Acquire) != old.len() {
            // Already stale; the next read resets everything anyway.
            return;
        }
        let changed: std::collections::BTreeSet<_> =
            selected.iter().chain(new.keys()).copied().collect();
        let mut search = cache_lock(&indexes.search);
        for id in &changed {
            search.blocks.remove(&(id.0 / SEARCH_BLOCK_SIZE));
        }
        drop(search);
        cache_lock(&indexes.lists).changed(old, &changed, new);
        cache_lock(&indexes.audit).changed(&changed, new);
        if let Some(browser) = cache_lock(&indexes.browser).as_mut() {
            for id in &changed {
                browser.replace(old.get(id), new.get(id));
            }
        }
        // The adopted map keeps unselected old IDs and adds every staged one.
        let replaced = changed.iter().filter(|id| old.contains_key(id)).count();
        indexes.items.store(
            old.len() - replaced + new.len(),
            std::sync::atomic::Ordering::Release,
        );
    }
}
// Staged mutations don't need copies of the columns they invalidate.
impl Clone for CachedColumns {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl std::fmt::Debug for CachedColumns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedColumns(<redacted>)")
    }
}
impl PartialEq for CachedColumns {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
const SEARCH_BLOCK_SIZE: u64 = 256;
/// Active items in fixed ID ranges, each with lazily built columns, so an
/// edit rebuilds one block instead of the whole vault's columns.
#[derive(Default)]
struct SearchColumns {
    blocks: BTreeMap<u64, SearchBlock>,
}
#[derive(Default)]
struct SearchBlock {
    ids: Vec<usize>,
    names: std::sync::OnceLock<Column>,
    metadata: std::sync::OnceLock<Column>,
}
/// Values separated by `0xFF`, which never occurs in UTF-8: a match cannot
/// span two values or two items.
pub(super) struct Column {
    bytes: Zeroizing<Vec<u8>>,
    /// End offset (exclusive) of each item's values, by position.
    ends: Vec<usize>,
}
const COLUMN_SEPARATOR: u8 = 0xFF;
/// Append exactly `value.to_lowercase()` without a temporary string. ASCII
/// runs are copied and lowered in place; other characters use the same
/// per-character mapping as `str::to_lowercase`. Only the capital sigma is
/// context-dependent there (final form), so text containing it falls back.
fn push_lowercase(out: &mut SecretBuffer, value: &str) {
    if value.contains('\u{3A3}') {
        let normalized = Zeroizing::new(value.to_lowercase());
        out.extend_from_slice(normalized.as_bytes());
        return;
    }
    let mut rest = value;
    while !rest.is_empty() {
        let ascii = rest
            .bytes()
            .position(|byte| !byte.is_ascii())
            .unwrap_or(rest.len());
        let start = out.len();
        out.extend_from_slice(&rest.as_bytes()[..ascii]);
        out[start..].make_ascii_lowercase();
        rest = &rest[ascii..];
        if let Some(c) = rest.chars().next() {
            let mut encoded = Zeroizing::new([0u8; 4]);
            for lower in c.to_lowercase() {
                out.extend_from_slice(lower.encode_utf8(&mut *encoded).as_bytes());
            }
            rest = &rest[c.len_utf8()..];
        }
    }
}
impl Column {
    fn new(items: &[&Item], normalize: bool, values: impl Fn(&Item, &mut dyn FnMut(&str))) -> Self {
        let mut len = 0;
        for item in items {
            values(item, &mut |value| len += value.len() + 1);
        }
        // Usually exact for ASCII and same-width Unicode lowercasing. If
        // Unicode expands, SecretBuffer wipes the allocation it replaces.
        let mut bytes = SecretBuffer::with_capacity(len);
        let mut ends = Vec::with_capacity(items.len());
        for item in items {
            values(item, &mut |value| {
                if normalize {
                    push_lowercase(&mut bytes, value);
                } else {
                    bytes.extend_from_slice(value.as_bytes());
                }
                bytes.extend_from_slice(&[COLUMN_SEPARATOR]);
            });
            ends.push(bytes.len());
        }
        Self {
            bytes: bytes.into_inner(),
            ends,
        }
    }
    /// Whether each position holds a value containing `finder`'s needle.
    fn hits(&self, finder: &memchr::memmem::Finder<'_>, mut hit: impl FnMut(usize)) {
        let mut start = 0;
        let mut position = 0;
        while start < self.bytes.len()
            && let Some(offset) = finder.find(&self.bytes[start..])
        {
            let at = start + offset;
            // Matches arrive in order: walk forward to the item holding this
            // one (amortized constant time per item), then skip its rest.
            while self.ends[position] <= at {
                position += 1;
            }
            hit(position);
            start = self.ends[position];
            position += 1;
        }
    }
}
impl Vault {
    /// IDs of active items whose name (or public metadata) column matches,
    /// in ID order. Each block's ID layout is checked against the item map
    /// on every search, so a stale layout is rebuilt, never trusted.
    fn column_hits(&self, finder: &memchr::memmem::Finder<'_>, metadata: bool) -> Vec<usize> {
        let mut search = cache_lock(&self.read_indexes().search);
        let mut matches = Vec::new();
        let mut items = self.active_items().peekable();
        let mut block_items: Vec<&Item> = Vec::with_capacity(SEARCH_BLOCK_SIZE as usize);
        let mut live = 0;
        while let Some(first) = items.peek() {
            let number = first.entry.id as u64 / SEARCH_BLOCK_SIZE;
            block_items.clear();
            while let Some(item) =
                items.next_if(|item| item.entry.id as u64 / SEARCH_BLOCK_SIZE == number)
            {
                block_items.push(item);
            }
            live += 1;
            let block = search.blocks.entry(number).or_default();
            if !block
                .ids
                .iter()
                .copied()
                .eq(block_items.iter().map(|item| item.entry.id))
            {
                *block = SearchBlock {
                    ids: block_items.iter().map(|item| item.entry.id).collect(),
                    ..Default::default()
                };
            }
            let column = if metadata {
                &block.metadata
            } else {
                &block.names
            };
            let column = column.get_or_init(|| {
                Column::new(&block_items, metadata, |item, push| {
                    if metadata {
                        item.public_search_values(|value| push(value));
                    } else {
                        // Keep the small name cache: rebuilding one edited
                        // block can reuse unchanged items' normalized names.
                        push(item.search_name());
                    }
                })
            });
            column.hits(finder, |position| matches.push(block.ids[position]));
        }
        if search.blocks.len() != live {
            // Drop blocks whose items were all deleted or trashed.
            let numbers: HashSet<u64> = self
                .active_items()
                .map(|item| item.entry.id as u64 / SEARCH_BLOCK_SIZE)
                .collect();
            search.blocks.retain(|number, _| numbers.contains(number));
        }
        matches
    }
}

#[cfg(test)]
#[path = "query_scalar_reference.rs"]
mod scalar_reference;

/// Search ASCII notes without allocating or retaining a normalized copy.
/// The needle has already been lowercased when preparing the query finder.
/// After eight candidate comparisons, fall back to the linear-time finder;
/// this bounds repeated-prefix inputs to O(haystack.len() + needle.len()).
/// Non-ASCII notes need whole-string Unicode lowercasing (including expansions
/// and contextual mappings), so they always use the existing fallback.
fn ascii_notes_match(text: &str, needle: &[u8]) -> Option<bool> {
    if !text.is_ascii() {
        return None;
    }
    if needle.is_empty() {
        return Some(true);
    }
    if !needle.is_ascii() || needle.len() > text.len() {
        return Some(false);
    }
    let haystack = text.as_bytes();
    let first = needle[0];
    let starts = &haystack[..haystack.len() - needle.len() + 1];
    for (attempt, start) in
        memchr::memchr2_iter(first, first.to_ascii_uppercase(), starts).enumerate()
    {
        if attempt == 8 {
            return None;
        }
        if haystack[start..start + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
#[path = "query_finder_reference.rs"]
mod finder_reference;

impl Item {
    fn matches_list_metadata(&self, options: &ListOptions) -> bool {
        options.kind.is_none_or(|kind| self.metadata.kind == kind)
            && options
                .favorite
                .is_none_or(|expected| self.metadata.favorite == expected)
            && options.tags.iter().all(|tag| self.metadata.has_tag(tag))
            && options
                .has_totp
                .is_none_or(|expected| self.authenticator.is_some() == expected)
    }
}

/// Only numeric IDs/ranks are retained. Invalidation follows the owned vault
/// data: edits clear it, replacements start empty, and staged copies don't copy it.
#[derive(Debug, Default)]
pub(super) struct CachedNameOrder(pub std::sync::OnceLock<HashMap<usize, usize>>);
impl Clone for CachedNameOrder {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl PartialEq for CachedNameOrder {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

#[cfg(test)]
#[path = "query_list_reference.rs"]
mod list_reference;

#[cfg(test)]
#[path = "query_dispatch_reference.rs"]
mod dispatch_reference;

#[cfg(test)]
#[path = "query_read_reference.rs"]
pub(super) mod read_reference;

#[cfg(test)]
mod compact_column_tests {
    use super::*;

    #[test]
    fn direct_lowercase_matches_str_to_lowercase() {
        let samples = [
            "",
            "plain ascii",
            "MiXeD ASCII 123 !@#",
            "École account 000001",
            "İSTANBUL",
            "ΟΔΟΣ ΟΣ Σ σ",
            "ΣΑΣ.",
            "Straße ẞ ǅ ǈ",
            "ÅNGSTRÖM Ωhm K",
            "日本語 テキスト",
            "emoji 😀 MIXED",
            "\u{130}\u{307}x",
            "ꞫꞬꞭ ᏸᏹ Ꭰ",
        ];
        // Every scalar value in the multilingual planes, alone and in context.
        let all: String = (0u32..0x3_0000).filter_map(char::from_u32).collect();
        for value in samples.iter().copied().chain([all.as_str()]) {
            let mut out = SecretBuffer::default();
            push_lowercase(&mut out, value);
            assert_eq!(&out[..], value.to_lowercase().as_bytes(), "{value:?}");
        }
        for c in (0u32..0x11_0000).filter_map(char::from_u32) {
            let value = format!("A{c}b{c}");
            let mut out = SecretBuffer::default();
            push_lowercase(&mut out, &value);
            assert_eq!(&out[..], value.to_lowercase().as_bytes(), "{c:?}");
        }
    }

    #[test]
    fn columns_preserve_unicode_and_field_boundaries_without_duplicate_item_caches() {
        let mut vault = Vault::from_entries(
            vec![
                VaultEntry {
                    id: 1,
                    name: "ΟΣ".into(),
                    username: Some("İSTANBUL".into()),
                    ..Default::default()
                },
                VaultEntry {
                    id: 2,
                    name: "cross".into(),
                    username: Some("boundary".into()),
                    ..Default::default()
                },
                VaultEntry {
                    id: 3,
                    name: "Note".into(),
                    notes: Some("Never-cache-note-value".into()),
                    ..Default::default()
                },
            ],
            None,
        );
        vault.item_mut(1).unwrap().metadata.custom_fields = vec![
            CustomField {
                name: "Public".into(),
                value: "PUBLIC-VALUE".into(),
                secret: false,
            },
            CustomField {
                name: "Protected".into(),
                value: "Never-cache-secret".into(),
                secret: true,
            },
        ];
        for (query, expected) in [
            ("ος", vec![1]),
            ("i\u{307}stanbul", vec![1]),
            ("public-value", vec![1]),
            ("never-cache-secret", vec![]),
            ("crossboundary", vec![]),
            ("never-cache-note-value", vec![3]),
        ] {
            let page = vault
                .management_list(SearchFilter {
                    query: Some(query.into()),
                    list: ListOptions {
                        sort: SortField::Id,
                        ..Default::default()
                    },
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(
                page.items.iter().map(|item| item.id).collect::<Vec<_>>(),
                expected,
                "{query}"
            );
        }
        for item in vault.active_items() {
            assert!(item.search.0.metadata.get().is_none());
            assert!(item.search.0.name.get().is_none());
        }
        let page = vault
            .management_list(SearchFilter {
                name: Some("ος".into()),
                list: ListOptions {
                    sort: SortField::Id,
                    ..Default::default()
                },
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.items[0].id, 1);
        for item in vault.active_items() {
            assert!(item.search.0.metadata.get().is_none());
        }
        let search = cache_lock(&vault.read_indexes().search);
        for block in search.blocks.values() {
            if let Some(column) = block.metadata.get() {
                for private in ["never-cache-secret", "never-cache-note-value"] {
                    assert!(memchr::memmem::find(&column.bytes, private.as_bytes()).is_none());
                }
            }
        }
    }
}
