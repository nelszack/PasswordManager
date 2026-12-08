//! Bounded session-local result sets. Only IDs and ordering policy are retained.
use super::*;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(super) const CURSOR_EXPIRED: &str = "List cursor expired; restart the list";
const MAX_SETS: usize = 4;
const MAX_IDS: usize = 100_000;
const TTL: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub(super) struct ResultSet {
    token: Zeroizing<String>,
    pub revision: u64,
    pub ids: Arc<Zeroizing<Vec<usize>>>,
    pub refreshable: bool,
    pub sort: SortField,
    pub descending: bool,
    touched: Instant,
}
impl ResultSet {
    pub fn token(&self) -> String {
        self.token.to_string()
    }
}
#[derive(Default)]
pub(super) struct CachedResults(Mutex<VecDeque<ResultSet>>);
impl std::fmt::Debug for CachedResults {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedResults(<redacted>)")
    }
}
impl Clone for CachedResults {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl PartialEq for CachedResults {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl CachedResults {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<ResultSet>> {
        self.0.lock().unwrap_or_else(|poison| {
            let mut cache = poison.into_inner();
            cache.clear();
            cache
        })
    }
    pub fn clear(&self) {
        self.lock().clear();
    }
    pub fn find(&self, token: &str) -> Option<ResultSet> {
        if token.len() != 32 {
            return None;
        }
        let mut cache = self.lock();
        cache.retain(|set| set.touched.elapsed() < TTL);
        let index = cache.iter().position(|set| set.token.as_str() == token)?;
        let mut set = cache.remove(index)?;
        set.touched = Instant::now();
        cache.push_back(set.clone());
        Some(set)
    }
    pub fn insert(
        &self,
        revision: u64,
        ids: Vec<usize>,
        filter: &SearchFilter,
    ) -> Option<ResultSet> {
        self.insert_shared(revision, Arc::new(Zeroizing::new(ids)), filter)
    }
    /// Retain an already shared ordered ID list (for example a cached order).
    pub fn insert_shared(
        &self,
        revision: u64,
        ids: Arc<Zeroizing<Vec<usize>>>,
        filter: &SearchFilter,
    ) -> Option<ResultSet> {
        if ids.len() > MAX_IDS {
            return None;
        }
        let options = &filter.list;
        let refreshable =
            unfiltered(filter) && matches!(options.sort, SortField::Id | SortField::Name);
        let set = ResultSet {
            token: Zeroizing::new(hex::encode(rand::random::<[u8; 16]>())),
            revision,
            ids,
            refreshable,
            sort: options.sort,
            descending: options.descending,
            touched: Instant::now(),
        };
        let mut cache = self.lock();
        while cache.len() >= MAX_SETS {
            cache.pop_front();
        }
        cache.push_back(set.clone());
        Some(set)
    }
}
/// Common sort orders and counted facets share the zeroized session lifetime.
#[derive(Default)]
pub(super) struct ListIndexes {
    orders: [Option<Arc<Zeroizing<Vec<usize>>>>; 5],
    facets: Option<FacetIndex>,
}
fn sort_slot(sort: SortField) -> usize {
    match sort {
        SortField::Id => 0,
        SortField::Name => 1,
        SortField::Created => 2,
        SortField::Modified => 3,
        SortField::PasswordAge => 4,
    }
}
fn slot_sort(slot: usize) -> SortField {
    [
        SortField::Id,
        SortField::Name,
        SortField::Created,
        SortField::Modified,
        SortField::PasswordAge,
    ][slot]
}
fn sort_time(item: &Item, sort: SortField) -> Option<jiff::Timestamp> {
    crate::clock::parse(match sort {
        SortField::Created => &item.entry.created,
        SortField::Modified => &item.entry.modified,
        _ => item.password_changed(),
    })
}
/// The one list order: the sort key, then ascending ID.
pub(super) fn compare_items(a: &Item, b: &Item, sort: SortField) -> std::cmp::Ordering {
    let order = match sort {
        SortField::Id => std::cmp::Ordering::Equal,
        SortField::Name => a.search_name().cmp(b.search_name()),
        _ => sort_time(a, sort).cmp(&sort_time(b, sort)),
    };
    order.then_with(|| a.entry.id.cmp(&b.entry.id))
}
/// Sort ID-ordered items into `compare_items` order. Stable sorts keep ID
/// order for ties, and timestamps are parsed once per item, not per comparison.
pub(super) fn sort_items(items: &mut [&Item], sort: SortField) {
    debug_assert!(items.is_sorted_by_key(|item| item.entry.id));
    match sort {
        SortField::Id => {}
        SortField::Name => items.sort_by(|a, b| a.search_name().cmp(b.search_name())),
        _ => items.sort_by_cached_key(|item| sort_time(item, sort)),
    }
}
/// Whether a list request has no filters, so every active item matches in a
/// cached order. Destructured so a new filter field cannot be silently ignored.
pub(super) fn unfiltered(filter: &SearchFilter) -> bool {
    let SearchFilter {
        query,
        name,
        username,
        url,
        notes,
        list,
    } = filter;
    let ListOptions {
        cursor: _,
        cache_results: _,
        offset: _,
        limit: _,
        include_facets: _,
        sort: _,
        descending: _,
        kind,
        has_totp,
        weak,
        stale_days,
        tags,
        favorite,
    } = list;
    query.is_none()
        && name.is_none()
        && username.is_none()
        && url.is_none()
        && notes.is_none()
        && kind.is_none()
        && has_totp.is_none()
        && !weak
        && stale_days.is_none()
        && tags.is_empty()
        && favorite.is_none()
}
/// Insert ordered `added` IDs into ordered `kept` IDs with one binary search
/// each: an edit compares O(log n) items instead of re-sorting the list.
/// `None` when a compared ID no longer resolves; callers rebuild or give up.
fn merge_ids(
    kept: &[usize],
    added: &[usize],
    mut cmp: impl FnMut(usize, usize) -> Option<std::cmp::Ordering>,
) -> Option<Vec<usize>> {
    let mut merged = Vec::with_capacity(kept.len() + added.len());
    let mut start = 0;
    for &id in added {
        let mut invalid = false;
        let offset = kept[start..].partition_point(|&existing| {
            cmp(existing, id).unwrap_or_else(|| {
                invalid = true;
                std::cmp::Ordering::Greater
            }) == std::cmp::Ordering::Less
        });
        if invalid {
            return None;
        }
        merged.extend_from_slice(&kept[start..start + offset]);
        merged.push(id);
        start += offset;
    }
    merged.extend_from_slice(&kept[start..]);
    Some(merged)
}
#[derive(Default)]
struct FacetIndex {
    total: usize,
    tags: BTreeMap<String, usize>,
    duo: BTreeMap<usize, Zeroizing<String>>,
}
impl Drop for FacetIndex {
    fn drop(&mut self) {
        for (mut tag, _) in std::mem::take(&mut self.tags) {
            tag.zeroize();
        }
    }
}
impl FacetIndex {
    fn change(&mut self, item: &Item, add: bool) {
        if !item.active() {
            return;
        }
        if add {
            self.total += 1;
        } else {
            debug_assert!(self.total > 0, "facet count follows indexed items");
            self.total = self.total.saturating_sub(1);
        }
        for tag in &item.metadata.tags {
            if add {
                *self.tags.entry(tag.clone()).or_default() += 1;
            } else if let Some(count) = self.tags.get_mut(tag) {
                *count -= 1;
                if *count == 0
                    && let Some((mut tag, _)) = self.tags.remove_entry(tag)
                {
                    tag.zeroize();
                }
            }
        }
        if add && item.duo.is_some() {
            self.duo
                .insert(item.entry.id, Zeroizing::new(item.entry.name.clone()));
        } else {
            self.duo.remove(&item.entry.id);
        }
    }
    fn result(&self) -> pm_contracts::vault::ListFacets {
        let mut duo_accounts: Vec<_> = self
            .duo
            .iter()
            .map(|(&id, name)| pm_contracts::vault::ItemLabel {
                id,
                name: name.to_string(),
            })
            .collect();
        duo_accounts.sort_by_cached_key(|item| item.name.to_lowercase());
        pm_contracts::vault::ListFacets {
            total: self.total,
            tags: self.tags.keys().cloned().collect(),
            duo_accounts,
        }
    }
}
impl ListIndexes {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
    /// Apply a committed overlay: `old` is the live map before adoption and
    /// `new` holds the staged items. Orders keep their unchanged IDs and
    /// binary-insert the changed ones; an inconsistent order is dropped.
    pub(super) fn changed(
        &mut self,
        old: &BTreeMap<ItemId, Item>,
        changed: &std::collections::BTreeSet<ItemId>,
        new: &BTreeMap<ItemId, Item>,
    ) {
        if let Some(facets) = &mut self.facets {
            for id in changed {
                if let Some(item) = old.get(id) {
                    facets.change(item, false);
                }
                if let Some(item) = new.get(id) {
                    facets.change(item, true);
                }
            }
        }
        let removed: HashSet<usize> = changed.iter().filter_map(|id| id.public().ok()).collect();
        let lookup = |id: usize| {
            let id = ItemId::from_public(id).ok()?;
            new.get(&id).or_else(|| old.get(&id))
        };
        let added: Vec<&Item> = changed
            .iter()
            .filter_map(|id| new.get(id))
            .filter(|item| item.active())
            .collect();
        for (slot, order) in self.orders.iter_mut().enumerate() {
            let Some(ids) = order.take() else {
                continue;
            };
            let sort = slot_sort(slot);
            let kept: Vec<usize> = ids
                .iter()
                .copied()
                .filter(|id| !removed.contains(id))
                .collect();
            // `sort_items` needs ID order, so each order sorts its own copy.
            let mut sorted = added.clone();
            sort_items(&mut sorted, sort);
            let added_ids: Vec<usize> = sorted.iter().map(|item| item.entry.id).collect();
            *order = merge_ids(&kept, &added_ids, |a, b| {
                Some(compare_items(lookup(a)?, lookup(b)?, sort))
            })
            .map(|ids| Arc::new(Zeroizing::new(ids)));
        }
    }
}
impl Vault {
    pub(super) fn has_ordered_ids(&self, sort: SortField) -> bool {
        query::cache_lock(&self.read_indexes().lists).orders[sort_slot(sort)].is_some()
    }
    /// All active item IDs in `compare_items` order, built once per session
    /// and then maintained per committed change.
    pub(super) fn ordered_ids(&self, sort: SortField) -> Arc<Zeroizing<Vec<usize>>> {
        let mut lists = query::cache_lock(&self.read_indexes().lists);
        lists.orders[sort_slot(sort)]
            .get_or_insert_with(|| {
                let mut items: Vec<_> = self.active_items().collect();
                sort_items(&mut items, sort);
                Arc::new(Zeroizing::new(
                    items.into_iter().map(|item| item.entry.id).collect(),
                ))
            })
            .clone()
    }
    pub(super) fn cached_facets(&self) -> pm_contracts::vault::ListFacets {
        let mut lists = query::cache_lock(&self.read_indexes().lists);
        lists
            .facets
            .get_or_insert_with(|| {
                let mut facets = FacetIndex::default();
                for item in self.active_items() {
                    facets.change(item, true);
                }
                facets
            })
            .result()
    }
}

impl Vault {
    pub fn refresh_list(
        &self,
        token: &str,
        loaded: usize,
    ) -> Result<Option<pm_contracts::vault::ListRefresh>, VaultError> {
        if loaded > MAX_IDS {
            return Err(VaultError::Validation("Too many loaded list items".into()));
        }
        let Some(old) = self
            .data
            .list_results
            .find(token)
            .filter(|set| set.refreshable)
        else {
            return Ok(None);
        };
        let previous: HashSet<_> = old.ids.iter().take(loaded).copied().collect();
        let mut changed = HashSet::new();
        let set = if old.revision == self.data.revision {
            old.clone()
        } else {
            let Some((base, revision, ids)) = &self.metadata.changes else {
                return Ok(None);
            };
            if *base != old.revision || *revision != self.data.revision {
                return Ok(None);
            }
            changed.extend(ids.iter().copied());
            let kept: Vec<usize> = old
                .ids
                .iter()
                .filter(|id| !changed.contains(id))
                .copied()
                .collect();
            // Kept IDs must still be active; a missing one means the cached
            // order no longer describes this vault, so the client reloads.
            let compare = |a: usize, b: usize| {
                let item = |id| self.item(id).filter(|item| item.active());
                let cmp = compare_items(item(a)?, item(b)?, old.sort);
                Some(if old.descending { cmp.reverse() } else { cmp })
            };
            let mut added: Vec<_> = ids
                .iter()
                .filter_map(|id| self.item(*id))
                .filter(|item| item.active())
                .map(|item| item.entry.id)
                .collect();
            added.sort_by(|&a, &b| compare(a, b).unwrap_or(std::cmp::Ordering::Equal));
            let Some(ordered) = merge_ids(&kept, &added, compare) else {
                return Ok(None);
            };
            let filter = SearchFilter {
                list: ListOptions {
                    sort: old.sort,
                    descending: old.descending,
                    ..Default::default()
                },
                ..Default::default()
            };
            let Some(set) = self
                .data
                .list_results
                .insert(self.data.revision, ordered, &filter)
            else {
                return Ok(None);
            };
            set
        };
        let order: Vec<_> = set.ids.iter().take(loaded).copied().collect();
        let items = order
            .iter()
            .filter(|id| changed.contains(id) || !previous.contains(id))
            .filter_map(|id| self.item(*id))
            .map(|item| self.summary(item))
            .collect();
        Ok(Some(pm_contracts::vault::ListRefresh {
            cursor: set.token(),
            revision: self.data.revision,
            total: set.ids.len(),
            order,
            items,
            facets: (old.revision != self.data.revision).then(|| self.list_facets()),
        }))
    }
}
