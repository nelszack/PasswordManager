//! List implementation frozen at 2aaa0e5 for paired performance comparisons.
use super::*;
impl Vault {
    pub(in crate::vault) fn apply_list_options_list_reference<'a>(
        &'a self,
        mut items: Vec<&'a Item>,
        options: &ListOptions,
    ) -> Vec<&'a Item> {
        let now = crate::clock::now();
        items.retain(|item| {
            options.kind.is_none_or(|kind| item.metadata.kind == kind)
                && options
                    .favorite
                    .is_none_or(|expected| item.metadata.favorite == expected)
                && options.tags.iter().all(|tag| item.metadata.has_tag(tag))
                && options
                    .has_totp
                    .is_none_or(|expected| item.authenticator.is_some() == expected)
                && (!options.weak
                    || (!item.entry.password.is_empty()
                        && item.password_score() <= zxcvbn::Score::Two))
                && options
                    .stale_days
                    .is_none_or(|days| password_is_stale_at(item.password_changed(), days, now))
        });
        match options.sort {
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
    pub(in crate::vault) fn search_items_list_reference(
        &self,
        filter: &SearchFilter,
    ) -> Vec<&Item> {
        let lower = |value: Option<&str>| value.map(|v| Zeroizing::new(v.to_lowercase()));
        let query = lower(filter.query.as_deref());
        let name = lower(filter.name.as_deref());
        let username = lower(filter.username.as_deref());
        let url = lower(filter.url.as_deref());
        let notes = lower(filter.notes.as_ref().map(SecretString::expose));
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
    pub(in crate::vault) fn management_list_list_reference(
        &self,
        filter: SearchFilter,
    ) -> Result<ItemPage, VaultError> {
        let items = self.apply_list_options_list_reference(
            self.search_items_list_reference(&filter),
            &filter.list,
        );
        let total = items.len();
        let items = items.into_iter().map(|item| self.summary(item)).collect();
        Ok(ItemPage {
            cursor: None,
            items,
            total,
            truncated: false,
            revision: self.data.revision,
            facets: None,
        })
    }
}
