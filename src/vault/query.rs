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
                    self.active_items()
                        .filter(|item| {
                            finder
                                .find(item.search_metadata().name.as_bytes())
                                .is_some()
                        })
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
        self.active_items()
            .filter(|item| {
                if !item.matches_list_metadata(&filter.list) {
                    return false;
                }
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
                    contains(Some(&m.name), &name)
                        && contains(m.username.as_deref().map(String::as_str), &username)
                        && url
                            .as_ref()
                            .is_none_or(|q| m.urls.iter().any(|v| q.find(v.as_bytes()).is_some()))
                        && query.as_ref().is_none_or(|q| {
                            q.find(m.name.as_bytes()).is_some()
                                || m.username
                                    .as_ref()
                                    .is_some_and(|v| q.find(v.as_bytes()).is_some())
                                || m.urls.iter().any(|v| q.find(v.as_bytes()).is_some())
                                || m.tags.iter().any(|v| q.find(v.as_bytes()).is_some())
                                || m.fields.iter().any(|(name, value)| {
                                    q.find(name.as_bytes()).is_some()
                                        || value
                                            .as_ref()
                                            .is_some_and(|v| q.find(v.as_bytes()).is_some())
                                })
                                || notes_match(q)
                        })
                }) && notes.as_ref().is_none_or(notes_match)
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
#[path = "query_contiguous_experiment.rs"]
mod contiguous_experiment;
