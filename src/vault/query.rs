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
            SortField::Name
                if items.len() >= 128
                    && (self.data.name_order.0.get().is_some()
                        || items.len() >= self.data.items.len().div_ceil(2)) =>
            {
                let ranks = self.data.name_order.0.get_or_init(|| {
                    let mut ordered: Vec<_> = self.active_items().collect();
                    ordered.sort_by(|a, b| a.search_metadata().name.cmp(&b.search_metadata().name));
                    ordered
                        .into_iter()
                        .enumerate()
                        .map(|(rank, item)| (item.entry.id, rank))
                        .collect()
                });
                items.sort_by_cached_key(|item| {
                    ranks.get(&item.entry.id).copied().unwrap_or(usize::MAX)
                });
                // A missing rank sorts last; recover if a future mutation misses invalidation.
                if items
                    .last()
                    .is_some_and(|item| !ranks.contains_key(&item.entry.id))
                {
                    items.sort_by(|a, b| {
                        a.search_metadata()
                            .name
                            .cmp(&b.search_metadata().name)
                            .then_with(|| a.entry.id.cmp(&b.entry.id))
                    });
                }
            }
            SortField::Name => {
                items.sort_by(|a, b| a.search_metadata().name.cmp(&b.search_metadata().name));
            }
            // Search traverses the ID-ordered item map and retain preserves order.
            SortField::Id => {}
            _ => items.sort_by_cached_key(|item| {
                crate::clock::parse(match options.sort {
                    SortField::Created => &item.entry.created,
                    SortField::Modified => &item.entry.modified,
                    _ => item.password_changed(),
                })
            }),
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
                    let columns = self.search_columns();
                    let hits = columns.names.hits(&finder);
                    self.active_items()
                        .enumerate()
                        .filter(|&(position, item)| {
                            columns.hit(&hits, position, item).unwrap_or_else(|| {
                                finder
                                    .find(item.search_metadata().name.as_bytes())
                                    .is_some()
                            })
                        })
                        .map(|(_, item)| item)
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
        // An unfiltered list needs neither an index nor copies of metadata.
        let metadata_needed =
            query.is_some() || name.is_some() || username.is_some() || url.is_some();
        // Name and general-query metadata are each scanned once, over every
        // item's values in one buffer; notes are still searched per item.
        // Kind, favorite, tag, and code filters reject items first instead, so
        // those searches never index the items they skip.
        let columns = (!metadata_filter && (name.is_some() || query.is_some()))
            .then(|| self.search_columns());
        let column_hits = |column: fn(&SearchColumns) -> &Column, finder: &Option<_>| {
            columns.zip(finder.as_ref()).map(|(c, f)| column(c).hits(f))
        };
        let name_hits = column_hits(|c| &c.names, &name);
        // A one-byte query usually matches early in each item's name, where a
        // direct check is already cheap; the column pays off for longer ones.
        let query_hits = query
            .as_ref()
            .is_some_and(|q| q.needle().len() > 1)
            .then(|| column_hits(|c| &c.metadata, &query))
            .flatten();
        self.active_items()
            .enumerate()
            .filter(|&(position, item)| {
                if !item.matches_list_metadata(&filter.list) {
                    return false;
                }
                let column_hit = |hits: &Option<Vec<bool>>| {
                    columns
                        .zip(hits.as_ref())
                        .and_then(|(c, hits)| c.hit(hits, position, item))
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
                metadata.is_none_or(|m| {
                    // Reject cheap field constraints before scanning notes.
                    column_hit(&name_hits).unwrap_or_else(|| contains(Some(&m.name), &name))
                        && contains(m.username.as_deref().map(String::as_str), &username)
                        && url
                            .as_ref()
                            .is_none_or(|q| m.urls.iter().any(|v| q.find(v.as_bytes()).is_some()))
                        && query.as_ref().is_none_or(|q| {
                            column_hit(&query_hits).unwrap_or_else(|| m.matches_public(q))
                                || notes_match(q)
                        })
                }) && notes.as_ref().is_none_or(notes_match)
            })
            .map(|(_, item)| item)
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
pub(super) struct CachedSearch(pub std::sync::OnceLock<SearchMetadata>);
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
    /// Lowercased searchable fields, computed once until the item changes.
    pub(super) fn search_metadata(&self) -> &SearchMetadata {
        self.search.0.get_or_init(|| SearchMetadata::new(self))
    }
}
impl SearchMetadata {
    fn new(item: &Item) -> Self {
        let lower = |v: &str| Zeroizing::new(v.to_lowercase());
        Self {
            name: lower(&item.entry.name),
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
    /// Every public value a general query reads, in a fixed order. Notes and
    /// secret custom-field values are not part of the cached metadata.
    fn public_values(&self, mut each: impl FnMut(&[u8])) {
        each(self.name.as_bytes());
        if let Some(username) = &self.username {
            each(username.as_bytes());
        }
        for value in self.urls.iter().chain(&self.tags) {
            each(value.as_bytes());
        }
        for (name, value) in &self.fields {
            each(name.as_bytes());
            if let Some(value) = value {
                each(value.as_bytes());
            }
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
pub(super) struct CachedColumns(pub std::sync::OnceLock<SearchColumns>);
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
pub(super) struct SearchColumns {
    /// The active items, in `active_items` order, that each position describes.
    ids: Vec<usize>,
    names: Column,
    metadata: Column,
}
/// Values separated by `0xFF`, which never occurs in UTF-8: a match cannot
/// span two values or two items.
pub(super) struct Column {
    bytes: Zeroizing<Vec<u8>>,
    /// End offset (exclusive) of each item's values, by position.
    ends: Vec<usize>,
}
const COLUMN_SEPARATOR: u8 = 0xFF;
impl Column {
    fn new(items: &[&Item], values: impl Fn(&SearchMetadata, &mut dyn FnMut(&[u8]))) -> Self {
        // Size exactly first: growing would free unwiped copies of the text.
        let mut len = 0;
        for item in items {
            values(item.search_metadata(), &mut |value| len += value.len() + 1);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(len));
        let mut ends = Vec::with_capacity(items.len());
        for item in items {
            values(item.search_metadata(), &mut |value| {
                bytes.extend_from_slice(value);
                bytes.push(COLUMN_SEPARATOR);
            });
            ends.push(bytes.len());
        }
        debug_assert_eq!(bytes.len(), len);
        Self { bytes, ends }
    }
    /// Whether each position holds a value containing `finder`'s needle.
    fn hits(&self, finder: &memchr::memmem::Finder<'_>) -> Vec<bool> {
        let mut hits = vec![false; self.ends.len()];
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
            hits[position] = true;
            start = self.ends[position];
            position += 1;
        }
        hits
    }
}
impl SearchColumns {
    fn new(vault: &Vault) -> Self {
        let items: Vec<&Item> = vault.active_items().collect();
        Self {
            ids: items.iter().map(|item| item.entry.id).collect(),
            names: Column::new(&items, |m, push| push(m.name.as_bytes())),
            metadata: Column::new(&items, |m, push| m.public_values(|value| push(value))),
        }
    }
    /// The column result for `item` at `position`, or `None` when the columns
    /// no longer describe that item and the caller must check it directly.
    fn hit(&self, hits: &[bool], position: usize, item: &Item) -> Option<bool> {
        (*self.ids.get(position)? == item.entry.id).then(|| hits[position])
    }
}
impl Vault {
    fn search_columns(&self) -> &SearchColumns {
        self.data
            .search_columns
            .0
            .get_or_init(|| SearchColumns::new(self))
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
