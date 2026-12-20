//! Read paths frozen at fda0c9e (before the session read indexes), plus a
//! varied fixture and an edit sequence for differential tests: every indexed
//! read must match these whole-vault scans after each committed change.
use super::*;

/// Deterministic generator so failures reproduce without a seed dependency.
pub(in crate::vault) struct Lcg(pub u64);
impl Lcg {
    pub fn pick(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n
    }
    fn choose<'a, T>(&mut self, values: &'a [T]) -> &'a T {
        &values[self.pick(values.len())]
    }
}

/// Saved sites covering IDNs, IPs, ports, trailing dots, public suffixes,
/// wildcards, credentials, schemes, and malformed values.
pub(in crate::vault) const URLS: &[&str] = &[
    "https://example.com",
    "https://example.com:8443/login",
    "http://example.com",
    "https://EXAMPLE.com.",
    "https://sub.example.com",
    "https://a.b.example.com",
    "*.example.com",
    "https://*.example.com:8443",
    "*.co.uk",
    "*.example.co.uk",
    "https://shop.example.co.uk",
    "https://bücher.example",
    "https://xn--bcher-kva.example",
    "https://192.168.1.10:8080",
    "https://[::1]:8443",
    "not a url",
    "ftp://example.com",
    "https://user:pass@example.com",
    "example.org",
    "https://example.com\\evil",
    "*.192.168.1.10",
    "",
];
/// Requested origins, including some that only a wildcard or port matches.
pub(in crate::vault) const ORIGINS: &[&str] = &[
    "https://example.com",
    "https://example.com:8443",
    "http://example.com",
    "https://example.com.",
    "https://sub.example.com",
    "https://deep.sub.example.com",
    "https://a.b.example.com:8443",
    "https://example.co.uk",
    "https://shop.example.co.uk",
    "https://x.co.uk",
    "https://bücher.example",
    "https://192.168.1.10:8080",
    "https://192.168.1.10",
    "https://[::1]:8443",
    "https://example.org",
    "https://*.example.com",
    "not a url",
    "",
];
const NAMES: &[&str] = &[
    "Alpha", "alpha", "ALPHA", "Émile", "zeta", "Bank", "bank", "Straße", "mail", "Ω", "",
];
const TIMES: &[&str] = &[
    "2020-01-01T00:00:00Z",
    "2024-06-01T12:00:00+00:00",
    "2024-06-01 12:00:00 +00:00",
    "2026-11-30T00:00:00Z",
    // Vault timestamps are validated, so ties (not invalid text) are the edge.
    "2020-01-01T00:00:00.000Z",
];
const PASSWORDS: &[&str] = &[
    "",
    "password",
    "correct horse battery staple",
    "Tr0ub4dor&3",
    "shared-secret-1",
    "x",
];
const KINDS: &[ItemKind] = &[
    ItemKind::Login,
    ItemKind::Login,
    ItemKind::Login,
    ItemKind::SecureNote,
    ItemKind::PaymentCard,
    ItemKind::Identity,
    ItemKind::Wifi,
    ItemKind::ApiSecret,
];
const TAGS: &[&str] = &["Work", "work", "Home", "ünï"];

pub(in crate::vault) fn read_fixture(size: usize, seed: u64) -> Vault {
    let mut rng = Lcg(seed);
    let entries = (1..=size)
        .map(|id| VaultEntry {
            id,
            name: format!("{} {:02}", rng.choose(NAMES), rng.pick(40)),
            username: match rng.pick(4) {
                0 => None,
                1 => Some("Alice".into()),
                2 => Some(" alice ".into()),
                _ => Some(format!("person-{}", rng.pick(20))),
            },
            password: (*rng.choose(PASSWORDS)).into(),
            url: (rng.pick(5) != 0).then(|| (*rng.choose(URLS)).into()),
            notes: (rng.pick(3) == 0).then(|| "private note".into()),
            created: (*rng.choose(TIMES)).into(),
            modified: (*rng.choose(TIMES)).into(),
        })
        .collect();
    let mut vault = Vault::from_entries(entries, None);
    for id in 1..=size {
        let item = vault
            .data
            .items
            .get_mut(&ItemId::from_public(id).unwrap())
            .unwrap();
        item.metadata.kind = *rng.choose(KINDS);
        item.metadata.additional_urls = (0..rng.pick(3))
            .map(|_| (*rng.choose(URLS)).to_owned())
            .collect();
        item.metadata.tags = (0..rng.pick(3))
            .map(|_| (*rng.choose(TAGS)).to_owned())
            .collect();
        item.metadata.favorite = rng.pick(4) == 0;
        item.metadata.password_changed = (rng.pick(2) == 0).then(|| (*rng.choose(TIMES)).into());
        item.metadata.custom_fields = vec![CustomField {
            name: "Token".into(),
            value: "hidden-field-value".into(),
            secret: true,
        }];
        match rng.pick(12) {
            0 => {
                item.lifecycle = Lifecycle::Trashed {
                    deleted_at: "2026-01-01T00:00:00Z".into(),
                }
            }
            1 => {
                item.authenticator = Some(Box::new(
                    Authenticator::parse("otpauth://totp/T?secret=GEZDGNBVGY3TQOJQ")
                        .expect("fixture TOTP"),
                ))
            }
            2 => {
                item.duo = Some(Box::new(DuoRecord {
                    credentials: DuoCredentials {
                        host: "api-12345678.duosecurity.com".into(),
                        akey: "akey".into(),
                        pkey: "pkey".into(),
                        private_key: "key".into(),
                    },
                    review_key: None,
                }))
            }
            _ => {}
        }
    }
    vault
}

impl Vault {
    fn apply_list_options_read_reference<'a>(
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
            SortField::Name => {
                items.sort_by(|a, b| a.search_metadata().name.cmp(&b.search_metadata().name));
            }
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
    fn list_facets_read_reference(&self) -> pm_contracts::vault::ListFacets {
        let mut total = 0;
        let mut tags = std::collections::BTreeSet::new();
        let mut duo_accounts = Vec::new();
        for item in self.active_items() {
            total += 1;
            tags.extend(item.metadata.tags.iter().map(String::as_str));
            if item.duo.is_some() {
                duo_accounts.push(pm_contracts::vault::ItemLabel {
                    id: item.entry.id,
                    name: item.entry.name.clone(),
                });
            }
        }
        duo_accounts.sort_by_cached_key(|item| item.name.to_lowercase());
        pm_contracts::vault::ListFacets {
            total,
            tags: tags.into_iter().map(str::to_owned).collect(),
            duo_accounts,
        }
    }
    /// The page `management_list` returned before, without a cursor.
    pub(in crate::vault) fn management_list_read_reference(
        &self,
        filter: &SearchFilter,
    ) -> ItemPage {
        let matches = self.apply_list_options_read_reference(
            self.search_items_finder_reference(filter),
            &filter.list,
        );
        ItemPage {
            cursor: None,
            total: matches.len(),
            truncated: false,
            items: matches
                .into_iter()
                .skip(filter.list.offset)
                .take(filter.list.limit.unwrap_or(usize::MAX))
                .map(|item| self.summary(item))
                .collect(),
            revision: self.data.revision,
            facets: filter
                .list
                .include_facets
                .then(|| self.list_facets_read_reference()),
        }
    }
    /// The audit report `prepare_audit` + `findings` produced before.
    pub(in crate::vault) fn audit_read_reference(
        &self,
        options: &AuditOptions,
        now: jiff::Timestamp,
        breached: Option<&HashMap<String, u64>>,
    ) -> AuditReport {
        let entries = self
            .active_items()
            .filter(|item| {
                let kind = item.metadata.kind;
                ItemKind::PASSWORD_KINDS.contains(&kind)
                    && (kind == ItemKind::Login || !item.entry.password.is_empty())
            })
            .map(|item| {
                let entry = &item.entry;
                let kind = item.metadata.kind;
                let changed = item.password_changed();
                AuditEntrySnapshot {
                    id: entry.id,
                    labels: std::sync::Arc::new(AuditLabels {
                        name: entry.name.clone(),
                        username: entry.username.clone(),
                        password_hash: audit::password_hash(&entry.password),
                        password_changed: changed.to_string(),
                        identity: (
                            format!(
                                "{kind}:{}",
                                entry
                                    .url
                                    .as_deref()
                                    .and_then(hostname)
                                    .unwrap_or_else(|| entry.name.to_ascii_lowercase())
                            ),
                            entry.username.as_deref().unwrap_or("").to_ascii_lowercase(),
                        ),
                    }),
                    weak: item.password_score() <= zxcvbn::Score::Two,
                    stale: options
                        .stale_days
                        .is_some_and(|days| password_is_stale_at(changed, days, now)),
                    missing_totp: options.require_totp
                        && kind == ItemKind::Login
                        && item.authenticator.is_none(),
                }
            })
            .collect();
        AuditSnapshot {
            entries,
            cached: None,
        }
        .findings(breached, None)
    }
}

/// One committed edit applied to a fixture vault.
pub(in crate::vault) type ReadEdit = Box<dyn Fn(&mut Vault, &mut Lcg)>;

/// Committed edits that touch every indexed property: names, passwords,
/// kinds, URLs, tags, favorites, lifecycle, new IDs in a new search block,
/// deletions, and a direct `item_mut` (which drops every index).
pub(in crate::vault) fn read_edits() -> Vec<ReadEdit> {
    fn key() -> VaultCredentials {
        VaultCredentials::default()
    }
    fn some_active(vault: &Vault, rng: &mut Lcg) -> usize {
        let ids: Vec<_> = vault.active_items().map(|item| item.entry.id).collect();
        ids[rng.pick(ids.len())]
    }
    fn edit(vault: &mut Vault, change: TypedUpdate) {
        vault
            .update_typed_entry_with_limit(change, &mut key(), 5)
            .unwrap();
    }
    fn change(id: usize) -> TypedUpdate {
        TypedUpdate::from(EntryUpdate {
            target: Target::Id(id),
            update: EntryChanges::default(),
            password: None,
        })
    }
    vec![
        Box::new(|vault, rng| {
            let mut update = change(some_active(vault, rng));
            update.entry.update.name = Some("aaa renamed first".into());
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            let mut update = change(some_active(vault, rng));
            update.entry.password = Some("shared-secret-1".into());
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            // A kind change leaves or enters the browser and audit indexes.
            let id = some_active(vault, rng);
            let mut update = change(id);
            update.kind = Some(
                if vault.item(id).unwrap().metadata.kind == ItemKind::Login {
                    ItemKind::SecureNote
                } else {
                    ItemKind::Login
                },
            );
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            let mut update = change(some_active(vault, rng));
            update.entry.update.url = Some("https://sub.example.com".into());
            update.add_url = vec!["https://example.com:8443".into()];
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            let mut update = change(some_active(vault, rng));
            update.clear_urls = true;
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            let mut update = change(some_active(vault, rng));
            update.add_tags = vec!["Fresh".into()];
            update.favorite = Some(true);
            update.entry.update.username = Some("ALICE".into());
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            let mut update = change(some_active(vault, rng));
            update.clear_tags = true;
            edit(vault, update);
        }),
        Box::new(|vault, rng| {
            let ids = vec![some_active(vault, rng), some_active(vault, rng)];
            let mut ids = ids;
            ids.dedup();
            vault
                .bulk_edit(
                    ids,
                    vault.vault_revision(),
                    crate::types::BulkAction::Trash,
                    &mut key(),
                )
                .unwrap();
        }),
        Box::new(|vault, rng| {
            let id = some_active(vault, rng);
            vault.delete_entry(Target::Id(id), &mut key()).unwrap();
        }),
        Box::new(|vault, _| {
            vault
                .add_typed_entry(
                    TypedEntry {
                        entry: PasswordEntry {
                            name: "Bank 00".into(),
                            username: Some("alice".into()),
                            password: "password".into(),
                            url: Some("https://deep.sub.example.com".into()),
                            notes: None,
                            copy: false,
                        },
                        kind: ItemKind::Login,
                        additional_urls: vec!["*.example.co.uk".into()],
                        custom_fields: vec![],
                        tags: vec!["Work".into()],
                        favorite: false,
                    },
                    &mut key(),
                )
                .unwrap();
        }),
        Box::new(|vault, _| {
            let trashed = vault
                .data
                .items
                .values()
                .find(|item| !item.active())
                .map(|item| item.entry.id);
            if let Some(id) = trashed {
                vault.restore_trashed(id, &mut key()).unwrap();
            }
        }),
        Box::new(|vault, rng| {
            let (a, b) = (some_active(vault, rng), some_active(vault, rng));
            let mut first = change(a);
            first.entry.update.name = Some("Zeta last".into());
            let mut second = change(b);
            second.entry.password = Some("password".into());
            let changes = if a == b {
                vec![first]
            } else {
                vec![first, second]
            };
            vault.update_many(changes, &mut key(), 5).unwrap();
        }),
        Box::new(|vault, rng| {
            let id = some_active(vault, rng);
            vault.set_test_totp(id, "otpauth://totp/T?secret=GEZDGNBVGY3TQOJQ");
        }),
    ]
}

#[test]
fn indexed_lists_match_whole_vault_scans_across_edits() {
    for (size, seed) in [(40, 1), (300, 2), (600, 3)] {
        let mut vault = read_fixture(size, seed);
        let mut rng = Lcg(seed * 31);
        let mut filters = Vec::new();
        for sort in [
            SortField::Id,
            SortField::Name,
            SortField::Created,
            SortField::Modified,
            SortField::PasswordAge,
        ] {
            for descending in [false, true] {
                for (offset, limit) in [
                    (0, None),
                    (0, Some(7)),
                    (size / 2, Some(50)),
                    (usize::MAX, Some(3)),
                ] {
                    filters.push(SearchFilter {
                        list: ListOptions {
                            sort,
                            descending,
                            offset,
                            limit,
                            include_facets: true,
                            ..Default::default()
                        },
                        ..Default::default()
                    });
                }
            }
        }
        for name in ["alpha", "ß", "renamed", "missing", "a"] {
            for sort in [SortField::Name, SortField::Id] {
                filters.push(SearchFilter {
                    name: Some(name.into()),
                    list: ListOptions {
                        sort,
                        ..Default::default()
                    },
                    ..Default::default()
                });
            }
        }
        for query in ["example", "person-1", "work", "hidden-field-value", "e"] {
            filters.push(SearchFilter {
                query: Some(query.into()),
                list: ListOptions {
                    sort: SortField::Name,
                    tags: if query == "e" {
                        vec!["work".into()]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                },
                ..Default::default()
            });
        }
        let check = |vault: &Vault, step: &str| {
            for filter in &filters {
                let mut actual = vault.management_list(filter.clone()).unwrap();
                actual.cursor = None;
                assert_eq!(
                    serde_json::to_value(actual).unwrap(),
                    serde_json::to_value(vault.management_list_read_reference(filter)).unwrap(),
                    "{step}: {filter:?}"
                );
            }
        };
        check(&vault, "initial");
        let edits = read_edits();
        for round in 0..3 {
            for (index, edit) in edits.iter().enumerate() {
                // Cursors opened before the edit refresh to the new order.
                let cursors: Vec<_> = [SortField::Id, SortField::Name]
                    .into_iter()
                    .flat_map(|sort| [(sort, false), (sort, true)])
                    .map(|(sort, descending)| {
                        let filter = SearchFilter {
                            list: ListOptions {
                                sort,
                                descending,
                                limit: Some(25),
                                cache_results: true,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        let cursor = vault
                            .management_list(filter.clone())
                            .unwrap()
                            .cursor
                            .unwrap();
                        (filter, cursor)
                    })
                    .collect();
                edit(&mut vault, &mut rng);
                let step = format!("round {round} edit {index}");
                check(&vault, &step);
                for (mut filter, cursor) in cursors {
                    let Some(refresh) = vault.refresh_list(&cursor, 40).unwrap() else {
                        continue;
                    };
                    filter.list.limit = None;
                    let expected = vault.management_list_read_reference(&filter);
                    assert_eq!(refresh.total, expected.total, "{step}");
                    assert_eq!(
                        refresh.order,
                        expected
                            .items
                            .iter()
                            .take(40)
                            .map(|item| item.id)
                            .collect::<Vec<_>>(),
                        "{step}: {filter:?}"
                    );
                }
            }
        }
        // Locking wipes every index with the item data.
        vault.zeroize();
        assert!(vault.data.search_columns.0.get().is_none());
    }
}

#[test]
fn cached_audits_match_full_audits_across_edits_and_clock_changes() {
    let mut vault = read_fixture(160, 7);
    let mut rng = Lcg(99);
    let at = |text: &str| text.parse::<jiff::Timestamp>().unwrap();
    let breached = HashMap::from([(audit::password_hash("password"), 3)]);
    let check = |vault: &Vault, step: &str| {
        for options in [
            AuditOptions::default(),
            AuditOptions {
                stale_days: Some(365),
                require_totp: true,
                ..Default::default()
            },
            AuditOptions {
                stale_days: Some(u64::MAX),
                ..Default::default()
            },
        ] {
            // Forward across the stale boundary of 2024-06-01 + 365 days,
            // then backwards: a cached report must not outlive either.
            for now in [
                "2025-05-31T12:00:00Z",
                "2025-06-01T11:59:59Z",
                "2025-06-01T12:00:00Z",
                "2026-12-06T00:00:00Z",
                "2025-01-01T00:00:00Z",
            ] {
                for _ in 0..2 {
                    let snapshot = vault
                        .prepare_audit_at(&options, at(now))
                        .finish(|| false)
                        .unwrap();
                    for breached in [None, Some(&breached)] {
                        assert_eq!(
                            serde_json::to_value(snapshot.findings(breached, None)).unwrap(),
                            serde_json::to_value(vault.audit_read_reference(
                                &options,
                                at(now),
                                breached
                            ))
                            .unwrap(),
                            "{step}: {options:?} at {now}"
                        );
                    }
                }
            }
        }
    };
    check(&vault, "initial");
    for (index, edit) in read_edits().iter().enumerate() {
        edit(&mut vault, &mut rng);
        check(&vault, &format!("edit {index}"));
    }
}
