//! Search/list dispatch frozen at f143a15; compiled only for paired tests.
use super::*;
impl Vault {
    pub(in crate::vault) fn search_items_before_dispatch(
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
    pub(in crate::vault) fn management_list_before_dispatch(
        &self,
        filter: SearchFilter,
    ) -> Result<ItemPage, VaultError> {
        if filter
            .list
            .limit
            .is_some_and(|limit| limit == 0 || limit > 1000)
        {
            return Err(VaultError::Validation(
                "List page size must be between 1 and 1000".into(),
            ));
        }
        if filter.list.cursor.is_some() && filter.list.limit.is_none() {
            return Err(VaultError::Validation(
                "A list cursor requires a page size".into(),
            ));
        }
        let (items, total, cursor) = if let Some(token) = &filter.list.cursor {
            let clean = SearchFilter {
                list: ListOptions {
                    offset: filter.list.offset,
                    limit: filter.list.limit,
                    include_facets: filter.list.include_facets,
                    cursor: Some(token.clone()),
                    ..Default::default()
                },
                ..Default::default()
            };
            if filter != clean {
                return Err(VaultError::Validation(
                    "A list cursor cannot be combined with search filters or ordering".into(),
                ));
            }
            let set = self
                .data
                .list_results
                .find(token)
                .filter(|set| set.revision == self.data.revision)
                .ok_or_else(|| VaultError::Conflict(list_cache::CURSOR_EXPIRED.into()))?;
            let items = set
                .ids
                .iter()
                .skip(filter.list.offset)
                .take(filter.list.limit.unwrap())
                .map(|&id| self.summary(self.item(id).expect("current cached item")))
                .collect();
            (items, set.ids.len(), Some(set.token()))
        } else {
            let matches =
                self.apply_list_options(self.search_items_before_dispatch(&filter), &filter.list);
            let total = matches.len();
            let cursor = if filter.list.cache_results && filter.list.limit.is_some() {
                self.data
                    .list_results
                    .insert(
                        self.data.revision,
                        matches.iter().map(|item| item.entry.id).collect(),
                        &filter,
                    )
                    .map(|set| set.token())
            } else {
                None
            };
            let items = matches
                .into_iter()
                .skip(filter.list.offset)
                .take(filter.list.limit.unwrap_or(usize::MAX))
                .map(|item| self.summary(item))
                .collect();
            (items, total, cursor)
        };
        let facets = filter.list.include_facets.then(|| self.list_facets());
        Ok(ItemPage {
            cursor,
            items,
            total,
            truncated: false,
            revision: self.data.revision,
            facets,
        })
    }
}
