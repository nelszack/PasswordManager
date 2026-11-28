//! Frozen pre-experiment search from 18a68f5, compiled only for tests.
//! Keeping both algorithms in one binary lets benchmarks share the same vault
//! allocation, metadata cache, compiler flags, and thermal conditions.
use super::*;
impl Vault {
    pub(in crate::vault) fn search_items_scalar(&self, filter: &SearchFilter) -> Vec<&Item> {
        let lower = |value: Option<&str>| value.map(|v| Zeroizing::new(v.to_lowercase()));
        let query = lower(filter.query.as_deref());
        let name = lower(filter.name.as_deref());
        let username = lower(filter.username.as_deref());
        let url = lower(filter.url.as_deref());
        let notes = lower(filter.notes.as_ref().map(SecretString::expose));
        // An unfiltered list needs neither an index nor copies of metadata.
        let metadata_needed =
            query.is_some() || name.is_some() || username.is_some() || url.is_some();
        self.active_items()
            .filter(|item| {
                let metadata = metadata_needed.then(|| item.search_metadata());
                let contains = |value: Option<&str>, needle: &Option<Zeroizing<String>>| {
                    needle
                        .as_ref()
                        .is_none_or(|n| value.is_some_and(|v| v.contains(n.as_str())))
                };
                let normalized_notes = std::cell::OnceCell::new();
                let notes_match = |needle: &str| {
                    normalized_notes
                        .get_or_init(|| lower(item.entry.notes.as_ref().map(SecretString::expose)))
                        .as_ref()
                        .is_some_and(|value| value.contains(needle))
                };
                metadata.is_none_or(|m| {
                    query.as_ref().is_none_or(|q| {
                        m.name.contains(q.as_str())
                            || m.username.as_ref().is_some_and(|v| v.contains(q.as_str()))
                            || m.urls.iter().any(|v| v.contains(q.as_str()))
                            || m.tags.iter().any(|v| v.contains(q.as_str()))
                            || notes_match(q)
                            || m.fields.iter().any(|(name, value)| {
                                name.contains(q.as_str())
                                    || value.as_ref().is_some_and(|v| v.contains(q.as_str()))
                            })
                    }) && contains(Some(&m.name), &name)
                        && contains(m.username.as_deref().map(String::as_str), &username)
                        && url
                            .as_ref()
                            .is_none_or(|q| m.urls.iter().any(|v| v.contains(q.as_str())))
                }) && notes.as_ref().is_none_or(|q| notes_match(q))
            })
            .collect()
    }
    pub(in crate::vault) fn management_list_scalar(
        &self,
        filter: SearchFilter,
    ) -> Result<ItemPage, VaultError> {
        let items = self.apply_list_options(self.search_items_scalar(&filter), &filter.list);
        let total = items.len();
        let items = items.into_iter().map(|item| self.summary(item)).collect();
        Ok(ItemPage {
            cursor: None,
            items,
            total,
            revision: self.data.revision,
            facets: None,
        })
    }
}
