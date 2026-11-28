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
        if ids.len() > MAX_IDS {
            return None;
        }
        let options = &filter.list;
        let refreshable = filter.query.is_none()
            && filter.name.is_none()
            && filter.username.is_none()
            && filter.url.is_none()
            && filter.notes.is_none()
            && options.kind.is_none()
            && options.favorite.is_none()
            && options.tags.is_empty()
            && options.has_totp.is_none()
            && !options.weak
            && options.stale_days.is_none()
            && matches!(options.sort, SortField::Id | SortField::Name);
        let set = ResultSet {
            token: Zeroizing::new(hex::encode(rand::random::<[u8; 16]>())),
            revision,
            ids: Arc::new(Zeroizing::new(ids)),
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
            let mut ordered: Vec<_> = old
                .ids
                .iter()
                .filter(|id| !changed.contains(id))
                .copied()
                .collect();
            for &id in ids {
                let Some(item) = self.item(id).filter(|i| i.active()) else {
                    continue;
                };
                let mut invalid = false;
                let index = ordered
                    .binary_search_by(|&existing| {
                        let Some(other) = self.item(existing).filter(|item| item.active()) else {
                            invalid = true;
                            return std::cmp::Ordering::Equal;
                        };
                        let cmp = match old.sort {
                            SortField::Name => other
                                .search_metadata()
                                .name
                                .cmp(&item.search_metadata().name)
                                .then_with(|| existing.cmp(&id)),
                            _ => existing.cmp(&id),
                        };
                        if old.descending { cmp.reverse() } else { cmp }
                    })
                    .unwrap_or_else(|index| index);
                if invalid {
                    return Ok(None);
                }
                ordered.insert(index, id);
            }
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
