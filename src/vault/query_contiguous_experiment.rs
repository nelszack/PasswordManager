//! Experiment (tests only): search normalized metadata laid out in one
//! contiguous buffer instead of one short string per field, so the SIMD
//! searcher runs over long haystacks. `0xFF` separates values: it never occurs
//! in UTF-8, so a match cannot span two values or two items.
use super::*;
use crate::benchmarks::Config;
use std::hint::black_box;

const SEPARATOR: u8 = 0xFF;

/// One searchable column for every active item, in `active_items` order.
struct Column<'a> {
    bytes: Zeroizing<Vec<u8>>,
    /// End offset (exclusive) of each item's values within `bytes`.
    ends: Vec<usize>,
    items: Vec<&'a Item>,
}

impl<'a> Column<'a> {
    fn build(vault: &'a Vault, values: impl Fn(&SearchMetadata, &mut dyn FnMut(&[u8]))) -> Self {
        let mut bytes = Zeroizing::new(Vec::new());
        let mut ends = Vec::new();
        let mut items = Vec::new();
        for item in vault.active_items() {
            values(item.search_metadata(), &mut |value| {
                bytes.extend_from_slice(value);
                bytes.push(SEPARATOR);
            });
            ends.push(bytes.len());
            items.push(item);
        }
        Self { bytes, ends, items }
    }

    /// Items with at least one value containing `finder`'s needle.
    fn search(&self, finder: &memchr::memmem::Finder<'_>) -> Vec<&'a Item> {
        let mut found = Vec::new();
        let mut position = 0;
        let mut index = 0;
        while let Some(offset) = finder.find(&self.bytes[position..]) {
            let at = position + offset;
            // Matches arrive in order: walk forward to the item holding this one
            // (amortized O(1) per item, unlike a binary search per hit).
            while self.ends[index] <= at {
                index += 1;
            }
            found.push(self.items[index]);
            position = self.ends[index];
            index += 1;
            if position >= self.bytes.len() {
                break;
            }
        }
        found
    }
}

fn names(vault: &Vault) -> Column<'_> {
    Column::build(vault, |m, push| push(m.name.as_bytes()))
}

/// Every public metadata value a general query reads, excluding notes.
fn metadata(vault: &Vault) -> Column<'_> {
    Column::build(vault, |m, push| {
        push(m.name.as_bytes());
        if let Some(username) = &m.username {
            push(username.as_bytes());
        }
        for value in m.urls.iter().chain(&m.tags) {
            push(value.as_bytes());
        }
        for (name, value) in &m.fields {
            push(name.as_bytes());
            if let Some(value) = value {
                push(value.as_bytes());
            }
        }
    })
}

/// The production per-field metadata scan, without notes.
fn metadata_per_field<'a>(vault: &'a Vault, finder: &memchr::memmem::Finder<'_>) -> Vec<&'a Item> {
    let q = |v: &str| finder.find(v.as_bytes()).is_some();
    vault
        .active_items()
        .filter(|item| {
            let m = item.search_metadata();
            q(&m.name)
                || m.username.as_ref().is_some_and(|v| q(v))
                || m.urls.iter().any(|v| q(v))
                || m.tags.iter().any(|v| q(v))
                || m.fields
                    .iter()
                    .any(|(name, value)| q(name) || value.as_ref().is_some_and(|v| q(v)))
        })
        .collect()
}

fn ids(items: &[&Item]) -> Vec<usize> {
    items.iter().map(|item| item.entry.id).collect()
}

#[test]
fn contiguous_columns_match_per_field_search() {
    let vault = super::super::benchmarks::fixture(300);
    let names = names(&vault);
    let metadata = metadata(&vault);
    for needle in [
        "account 000099",
        "account",
        "missing",
        "e",
        "école",
        "person-1",
        "production synthetic",
        "invalid\u{ff}",
        "",
    ] {
        let finder = memchr::memmem::Finder::new(needle.as_bytes());
        let by_name = vault.search_items(&SearchFilter {
            name: Some(needle.into()),
            ..Default::default()
        });
        assert_eq!(ids(&names.search(&finder)), ids(&by_name), "{needle}");
        assert_eq!(
            ids(&metadata.search(&finder)),
            ids(&metadata_per_field(&vault, &finder)),
            "{needle}"
        );
    }
}

#[test]
#[ignore = "opt-in contiguous-search experiment"]
fn contiguous_search_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let vault = super::super::benchmarks::fixture(size);
        vault.search_items(&SearchFilter {
            name: Some("warm".into()),
            ..Default::default()
        });
        let names = names(&vault);
        let metadata = metadata(&vault);
        config.measure(
            "contiguous-build",
            "names",
            size,
            || (),
            |_| self::names(&vault).bytes.len(),
        );
        config.measure(
            "contiguous-build",
            "metadata",
            size,
            || (),
            |_| self::metadata(&vault).bytes.len(),
        );
        for needle in ["account 000099", "missing-account", "e", "école"] {
            let filter = SearchFilter {
                name: Some(needle.into()),
                ..Default::default()
            };
            assert_eq!(
                ids(&names.search(&memchr::memmem::Finder::new(needle.as_bytes()))),
                ids(&vault.search_items(&filter))
            );
            // ABBA order on the same allocations; the finder is built inside
            // both timings, as production builds it per request.
            for (round, contiguous) in [(1, false), (1, true), (2, true), (2, false)] {
                let label = format!(
                    "{}/{needle}/{round}",
                    if contiguous { "contiguous" } else { "per-item" }
                );
                if contiguous {
                    config.measure(
                        "paired-name",
                        &label,
                        size,
                        || (),
                        |_| {
                            names.search(&memchr::memmem::Finder::new(black_box(needle).as_bytes()))
                        },
                    );
                } else {
                    config.measure(
                        "paired-name",
                        &label,
                        size,
                        || (),
                        |_| vault.search_items(black_box(&filter)),
                    );
                }
            }
        }
        for needle in ["person-1", "missing-account", "production synthetic", "e"] {
            for (round, contiguous) in [(1, false), (1, true), (2, true), (2, false)] {
                let label = format!(
                    "{}/{needle}/{round}",
                    if contiguous {
                        "contiguous"
                    } else {
                        "per-field"
                    }
                );
                if contiguous {
                    config.measure(
                        "paired-metadata",
                        &label,
                        size,
                        || (),
                        |_| {
                            metadata
                                .search(&memchr::memmem::Finder::new(black_box(needle).as_bytes()))
                        },
                    );
                } else {
                    config.measure(
                        "paired-metadata",
                        &label,
                        size,
                        || (),
                        |_| {
                            metadata_per_field(
                                &vault,
                                &memchr::memmem::Finder::new(black_box(needle).as_bytes()),
                            )
                        },
                    );
                }
            }
        }
    }
}
