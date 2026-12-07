//! Synthetic workloads, including private temporary durable stores. No user profile, network, or KDF.
use super::*;
use crate::benchmarks::Config;
use std::hint::black_box;

fn fixture(size: usize) -> Vault {
    let entries = (1..=size)
        .map(|id| VaultEntry {
            id,
            name: format!("École account {id:06}"),
            username: Some(format!("person-{id}@example.invalid")),
            password: format!("synthetic-password-{id:06}").into(),
            url: Some(format!(
                "https://service-{}.example.invalid/login",
                id % 100
            )),
            notes: Some(format!("Synthetic private note {id}: {}", "note ".repeat(40)).into()),
            created: "2026-01-01T00:00:00Z".into(),
            modified: "2026-01-01T00:00:00Z".into(),
        })
        .collect();
    let mut vault = Vault::from_entries(entries, None);
    vault.data.vault_id = [7; 16];
    for item in vault.data.items.values_mut() {
        item.metadata.additional_urls = vec!["https://alternate.example.invalid".into()];
        item.metadata.custom_fields = vec![
            CustomField {
                name: "Environment".into(),
                value: "production synthetic".into(),
                secret: false,
            },
            CustomField {
                name: "Token".into(),
                value: "synthetic-private-token".into(),
                secret: true,
            },
        ];
    }
    vault
}
fn filter() -> SearchFilter {
    SearchFilter {
        query: Some("person-1".into()),
        ..Default::default()
    }
}

#[test]
#[ignore = "opt-in performance workload; run npm run bench"]
fn performance_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let vault = fixture(size);
        config.measure(
            "core",
            "serialize_full",
            size,
            || (),
            |_| persistence::encode_document(black_box(&vault.data), None).unwrap(),
        );
        let id = ItemId::from_public(size.div_ceil(2)).unwrap();
        let mut staged = VaultData {
            name_order: query::CachedNameOrder::default(),
            list_results: list_cache::CachedResults::default(),
            search_columns: query::CachedColumns::default(),
            items: BTreeMap::from([(id, vault.data.items[&id].clone())]),
            vault_id: vault.data.vault_id,
            next_item_id: vault.data.next_item_id,
            revision: 1,
        };
        staged.items.get_mut(&id).unwrap().entry.name = "Synthetic changed record".into();
        let selected = HashSet::from([id]);
        let encoded =
            persistence::encode_document(&vault.data, Some((&staged, &selected))).unwrap();
        assert_eq!(
            persistence::decode_document(&encoded).unwrap().items[&id]
                .entry
                .name,
            "Synthetic changed record"
        );
        config.measure(
            "core",
            "serialize_one_item_overlay",
            size,
            || (),
            |_| {
                persistence::encode_document(black_box(&vault.data), Some((&staged, &selected)))
                    .unwrap()
            },
        );
        let query = filter();
        config.measure(
            "core",
            "search_cold",
            size,
            || vault.clone(),
            |cold| cold.management_list(black_box(query.clone())).unwrap(),
        );
        let expected = vault.management_list(query.clone()).unwrap().total;
        assert!(expected > 0);
        config.measure(
            "core",
            "search_warm",
            size,
            || (),
            |_| vault.management_list(black_box(query.clone())).unwrap(),
        );
        config.measure(
            "core",
            "search_notes",
            size,
            || (),
            |_| {
                vault
                    .management_list(SearchFilter {
                        notes: Some("private note 9".into()),
                        ..Default::default()
                    })
                    .unwrap()
            },
        );
        config.measure(
            "core",
            "browser_matching_warm",
            size,
            || (),
            |_| vault.browser_logins(black_box("https://service-1.example.invalid")),
        );
        config.measure(
            "core",
            "audit_cold",
            size,
            || {
                let mut cold = vault.clone();
                for item in cold.data.items.values_mut() {
                    item.strength = CachedStrength::default();
                }
                cold
            },
            |cold| cold.audit_snapshot(&AuditOptions::default()),
        );
        let name_filter = SearchFilter {
            name: Some("account 000099".into()),
            ..Default::default()
        };
        config.measure(
            "core",
            "search_cold_name",
            size,
            || vault.clone(),
            |cold| {
                cold.management_list(black_box(name_filter.clone()))
                    .unwrap()
            },
        );
        let session_key = || VaultCredentials::Session {
            encryption_key: [42; 32],
            salt: [7; 16],
            kdf: 1,
            memory_kib: 8192,
            iterations: 1,
            parallelism: 1,
        };
        let rename = || {
            TypedUpdate::from(EntryUpdate {
                target: Target::Id(1),
                update: EntryChanges {
                    name: Some("Changed synthetic account".into()),
                    ..Default::default()
                },
                password: None,
            })
        };
        config.measure(
            "core",
            "edit_first_name_search",
            size,
            || {
                let cold = vault.clone();
                cold.management_list(name_filter.clone()).unwrap();
                (cold, session_key())
            },
            |(edited, key)| {
                edited
                    .update_typed_entry_with_limit(rename(), key, 10)
                    .unwrap();
                edited
                    .management_list(black_box(name_filter.clone()))
                    .unwrap()
            },
        );
        let audit_options = AuditOptions::default();
        vault.audit_snapshot(&audit_options);
        config.measure(
            "core",
            "audit_warm",
            size,
            || (),
            |_| {
                vault
                    .audit_snapshot(black_box(&audit_options))
                    .findings(None, None)
            },
        );
        config.measure(
            "core",
            "audit_one_change",
            size,
            || {
                let cold = vault.clone();
                cold.audit_snapshot(&audit_options);
                (cold, session_key())
            },
            |(edited, key)| {
                edited
                    .update_typed_entry_with_limit(rename(), key, 10)
                    .unwrap();
                edited
                    .audit_snapshot(black_box(&audit_options))
                    .findings(None, None)
            },
        );
        for sort in [SortField::Id, SortField::Name] {
            let page_filter = SearchFilter {
                list: ListOptions {
                    sort,
                    offset: size / 2,
                    limit: Some(50),
                    include_facets: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            vault.management_list(page_filter.clone()).unwrap();
            config.measure(
                "core",
                if sort == SortField::Id {
                    "list_id_page"
                } else {
                    "list_name_page"
                },
                size,
                || (),
                |_| {
                    vault
                        .management_list(black_box(page_filter.clone()))
                        .unwrap()
                },
            );
        }
        let durable = || {
            let dir = tempfile::tempdir().unwrap();
            let mut value = vault.clone();
            value.store = VaultStore::File {
                directory: dir.path().into(),
                filename: "benchmark.enc".into(),
            };
            let mut key = VaultCredentials::Session {
                encryption_key: [42; 32],
                salt: [7; 16],
                kdf: 1,
                memory_kib: 8192,
                iterations: 1,
                parallelism: 1,
            };
            write_vault(&value, &mut key).unwrap();
            (dir, value, key)
        };
        let change = |id| {
            TypedUpdate::from(EntryUpdate {
                target: Target::Id(id),
                update: EntryChanges {
                    name: Some("Changed synthetic account".into()),
                    ..Default::default()
                },
                password: None,
            })
        };
        config.measure(
            "core",
            "mutation_durable",
            size,
            durable,
            |(_, value, key)| {
                value
                    .update_typed_entry_with_limit(change(1), key, 10)
                    .unwrap()
            },
        );
        config.measure(
            "core",
            "batch_mutation_durable",
            size,
            durable,
            |(_, value, key)| {
                value
                    .update_many(vec![change(1), change(size)], key, 10)
                    .unwrap()
            },
        );
        config.measure(
            "core",
            "export_json_streamed",
            size,
            || tempfile::tempdir().unwrap(),
            |dir| {
                vault
                    .export(
                        dir.path().join("export.json").to_str().unwrap().into(),
                        false,
                    )
                    .unwrap()
            },
        );
        let document = PortableExport {
            format: PORTABLE_FORMAT.into(),
            version: PORTABLE_VERSION,
            exported_at: "2026-01-01T00:00:00Z".into(),
            items: vault
                .active_items()
                .map(|item| PortableItem {
                    tags: vec![],
                    favorite: false,
                    attachments: vec![],
                    id: item.entry.id,
                    name: item.entry.name.clone(),
                    username: item.entry.username.clone(),
                    password: item.entry.password.clone(),
                    url: item.entry.url.clone(),
                    notes: item.entry.notes.clone(),
                    created: item.entry.created.clone(),
                    modified: item.entry.modified.clone(),
                    kind: item.metadata.kind,
                    additional_urls: item.metadata.additional_urls.clone(),
                    custom_fields: item.metadata.custom_fields.clone(),
                    password_changed: None,
                    password_history: vec![],
                    totp: None,
                    duo: None,
                })
                .collect(),
        };
        let json = Zeroizing::new(serde_json::to_string(&document).unwrap());
        assert_eq!(
            import::import_json(&json, "synthetic.json").unwrap().len(),
            size
        );
        config.measure(
            "core",
            "import_portable",
            size,
            || (),
            |_| import::import_json(black_box(&json), "synthetic.json").unwrap(),
        );
        let external = Zeroizing::new(
            serde_json::to_string(&json!({
                "encrypted": false,
                "items": (1..=size).map(|id| json!({
                    "type": 1, "name": format!("Synthetic account {id}"),
                    "creationDate": "2026-01-01T00:00:00Z", "revisionDate": "2026-01-01T00:00:00Z",
                    "login": { "username": format!("person-{id}@example.invalid"),
                        "password": format!("  exact synthetic-password-{id} \n"),
                        "uris": [{ "uri": "https://example.invalid" }] }
                })).collect::<Vec<_>>()
            }))
            .unwrap(),
        );
        config.measure(
            "core",
            "import_external",
            size,
            || (),
            |_| import::import_json(black_box(&external), "synthetic.json").unwrap(),
        );
    }
}

fn search_cases() -> [(&'static str, SearchFilter); 7] {
    [
        (
            "name_hit",
            SearchFilter {
                name: Some("account 000099".into()),
                ..Default::default()
            },
        ),
        (
            "name_miss",
            SearchFilter {
                name: Some("missing-account".into()),
                ..Default::default()
            },
        ),
        ("query_hit", filter()),
        (
            "query_miss",
            SearchFilter {
                query: Some("missing-account".into()),
                ..Default::default()
            },
        ),
        (
            "short_query",
            SearchFilter {
                query: Some("e".into()),
                ..Default::default()
            },
        ),
        (
            "unicode",
            SearchFilter {
                name: Some("ÉCOLE".into()),
                ..Default::default()
            },
        ),
        (
            "notes",
            SearchFilter {
                notes: Some("private note 9".into()),
                ..Default::default()
            },
        ),
    ]
}

/// Search-only workloads keep unrelated strength scoring and disk I/O out of
/// this experiment. Each call still runs the real management-list path.
#[test]
#[ignore = "opt-in SIMD experiment; see docs/development.md#performance-benchmarks"]
fn simd_search_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let vault = fixture(size);
        for (name, query) in search_cases() {
            let expected: Vec<_> = vault
                .search_items(&query)
                .iter()
                .map(|item| item.entry.id)
                .collect();
            config.measure(
                "search",
                name,
                size,
                || (),
                |_| {
                    let result = vault.search_items(black_box(&query));
                    assert_eq!(result.len(), expected.len());
                    result
                },
            );
            config.measure(
                "management",
                name,
                size,
                || (),
                |_| vault.management_list(black_box(query.clone())).unwrap(),
            );
        }
        config.measure(
            "search",
            "cold_name",
            size,
            || vault.clone(),
            |cold| {
                cold.search_items(black_box(&SearchFilter {
                    name: Some("account 000099".into()),
                    ..Default::default()
                }))
                .len()
            },
        );

        // Desktop-shaped normalized fields: isolate substring throughput and
        // compare per-field dispatch with one searcher prepared per query.
        let fields: Vec<_> = vault
            .active_items()
            .map(|item| {
                vec![
                    item.entry.name.to_lowercase(),
                    item.entry.username.as_ref().unwrap().to_lowercase(),
                    item.entry.url.as_ref().unwrap().to_lowercase(),
                ]
            })
            .collect();
        for needle in ["account 000099", "missing-account", "e", "école"] {
            let expected = fields
                .iter()
                .filter(|row| row.iter().any(|v| v.contains(needle)))
                .count();
            for engine in ["std", "memmem", "finder"] {
                let name = format!("{engine}/{needle}");
                config.measure(
                    "substring",
                    &name,
                    size,
                    || (),
                    |_| {
                        let needle = black_box(needle);
                        let finder = memchr::memmem::Finder::new(needle);
                        let found = fields
                            .iter()
                            .filter(|row| {
                                row.iter().any(|v| match engine {
                                    "std" => v.contains(needle),
                                    "memmem" => {
                                        memchr::memmem::find(v.as_bytes(), needle.as_bytes())
                                            .is_some()
                                    }
                                    _ => finder.find(v.as_bytes()).is_some(),
                                })
                            })
                            .count();
                        assert_eq!(found, expected);
                        black_box(found)
                    },
                );
            }
        }
    }
}

/// Check that search matches a test-only reference, then alternate the reference
/// and the shipped search on the same allocations. No runtime benchmark switch
/// is shipped in the application. The references are generic so both sides are
/// direct calls, as they were when each benchmark had its own copy.
fn paired_search_benchmarks<S, L>(
    cases: &[(&str, SearchFilter)],
    (reference_label, candidate_label): (&str, &str),
    search_reference: S,
    list_reference: L,
) where
    S: for<'a> Fn(&'a Vault, &SearchFilter) -> Vec<&'a Item>,
    L: Fn(&Vault, SearchFilter) -> Result<ItemPage, VaultError>,
{
    let config = Config::read();
    for &size in &config.sizes {
        let vault = fixture(size);
        for (name, query) in cases {
            let expected = search_reference(&vault, query);
            let actual = vault.search_items(query);
            assert_eq!(
                actual.iter().map(|i| i.entry.id).collect::<Vec<_>>(),
                expected.iter().map(|i| i.entry.id).collect::<Vec<_>>()
            );
            assert_eq!(
                serde_json::to_value(list_reference(&vault, query.clone()).unwrap()).unwrap(),
                serde_json::to_value(vault.management_list(query.clone()).unwrap()).unwrap()
            );
            // ABBA order exposes drift; scan and whole-list operations each use
            // identical warmed vault contents without allocation layout changes.
            for (round, reference) in [(1, true), (1, false), (2, false), (2, true)] {
                let label = format!(
                    "{}/{name}/{round}",
                    if reference {
                        reference_label
                    } else {
                        candidate_label
                    }
                );
                config.measure(
                    "paired-search",
                    &label,
                    size,
                    || (),
                    |_| {
                        if reference {
                            search_reference(&vault, black_box(query))
                        } else {
                            vault.search_items(black_box(query))
                        }
                    },
                );
                config.measure(
                    "paired-management",
                    &label,
                    size,
                    || (),
                    |_| {
                        if reference {
                            list_reference(&vault, black_box(query.clone())).unwrap()
                        } else {
                            vault.management_list(black_box(query.clone())).unwrap()
                        }
                    },
                );
            }
        }
    }
}

#[test]
#[ignore = "opt-in paired SIMD experiment; see docs/development.md#performance-benchmarks"]
fn simd_search_paired_benchmarks() {
    paired_search_benchmarks(
        &search_cases(),
        ("std", "finder"),
        Vault::search_items_scalar,
        Vault::management_list_scalar,
    );
}

/// Compare against SIMD search from 001c0eb.
#[test]
#[ignore = "opt-in paired SIMD experiment; see docs/development.md#performance-benchmarks"]
fn notes_search_paired_benchmarks() {
    let mut cases = Vec::from(search_cases());
    cases.extend([
        (
            "public_field",
            SearchFilter {
                query: Some("production synthetic".into()),
                ..Default::default()
            },
        ),
        (
            "combined",
            SearchFilter {
                query: Some("missing-account".into()),
                name: Some("account 000099".into()),
                ..Default::default()
            },
        ),
    ]);
    paired_search_benchmarks(
        &cases,
        ("previous", "notes-fast"),
        Vault::search_items_finder_reference,
        Vault::management_list_finder_reference,
    );
}

#[test]
#[ignore = "opt-in list optimization comparison"]
fn list_pipeline_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let mut vault = fixture(size);
        for (id, item) in &mut vault.data.items {
            item.entry.name = format!("École account {:06}", id.0 * 7919 % size as u64);
            item.metadata.kind = if id.0 % 10 == 0 {
                ItemKind::SecureNote
            } else {
                ItemKind::Login
            };
            item.metadata.favorite = id.0 % 10 == 0;
            item.metadata.tags = vec![if id.0 % 10 == 0 { "Work" } else { "Home" }.into()];
        }
        let cases = [
            ("unfiltered_id", SearchFilter::default()),
            (
                "kind_query",
                SearchFilter {
                    query: Some("missing-account".into()),
                    list: ListOptions {
                        kind: Some(ItemKind::SecureNote),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "tag_query",
                SearchFilter {
                    query: Some("missing-account".into()),
                    list: ListOptions {
                        tags: vec!["work".into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "favorite_query",
                SearchFilter {
                    query: Some("missing-account".into()),
                    list: ListOptions {
                        favorite: Some(true),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "name_order",
                SearchFilter {
                    list: ListOptions {
                        sort: SortField::Name,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
            (
                "name_page",
                SearchFilter {
                    list: ListOptions {
                        sort: SortField::Name,
                        limit: Some(50),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ),
        ];
        let mut cases = Vec::from(cases);
        cases.push((
            "name_page_facets",
            SearchFilter {
                list: ListOptions {
                    sort: SortField::Name,
                    limit: Some(50),
                    include_facets: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        for (name, filter) in cases {
            let before = vault
                .management_list_list_reference(filter.clone())
                .unwrap();
            let after = vault.management_list(filter.clone()).unwrap();
            assert_eq!(before.total, after.total);
            let expected: Vec<_> = before
                .items
                .iter()
                .take(filter.list.limit.unwrap_or(usize::MAX))
                .map(|i| i.id)
                .collect();
            assert_eq!(
                expected,
                after.items.iter().map(|i| i.id).collect::<Vec<_>>()
            );
            for (round, previous) in [(1, true), (1, false), (2, false), (2, true)] {
                let label = format!(
                    "{}/{name}/{round}",
                    if previous { "previous" } else { "current" }
                );
                if previous {
                    config.measure(
                        "list",
                        &label,
                        size,
                        || (),
                        |_| {
                            vault
                                .management_list_list_reference(black_box(filter.clone()))
                                .unwrap()
                        },
                    );
                    config.measure(
                        "wire",
                        &label,
                        size,
                        || (),
                        |_| {
                            serde_json::to_vec(
                                &vault
                                    .management_list_list_reference(black_box(filter.clone()))
                                    .unwrap(),
                            )
                            .unwrap()
                        },
                    );
                } else {
                    config.measure(
                        "list",
                        &label,
                        size,
                        || (),
                        |_| vault.management_list(black_box(filter.clone())).unwrap(),
                    );
                    config.measure(
                        "wire",
                        &label,
                        size,
                        || (),
                        |_| {
                            serde_json::to_vec(
                                &vault.management_list(black_box(filter.clone())).unwrap(),
                            )
                            .unwrap()
                        },
                    );
                }
            }
            if name == "name_page" || name == "name_page_facets" {
                println!(
                    "PAYLOAD {}",
                    serde_json::json!({ "size": size, "case": name, "previous_bytes": serde_json::to_vec(&before).unwrap().len(), "current_bytes": serde_json::to_vec(&after).unwrap().len() })
                );
            }
        }
        let filter = SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                limit: Some(50),
                ..Default::default()
            },
            ..Default::default()
        };
        for (round, previous) in [(1, true), (1, false), (2, false), (2, true)] {
            let label = format!(
                "{}/cold_name_page/{round}",
                if previous { "previous" } else { "current" }
            );
            if previous {
                config.measure(
                    "list",
                    &label,
                    size,
                    || vault.clone(),
                    |v| {
                        v.management_list_list_reference(black_box(filter.clone()))
                            .unwrap()
                    },
                );
            } else {
                config.measure(
                    "list",
                    &label,
                    size,
                    || vault.clone(),
                    |v| v.management_list(black_box(filter.clone())).unwrap(),
                );
            }
        }
    }
}

#[test]
#[ignore = "opt-in cursor, incremental refresh and durable bulk comparison"]
fn cursor_bulk_benchmarks() {
    use crate::types::BulkAction;
    let config = Config::read();
    for &size in &config.sizes {
        let vault = fixture(size);
        let first = SearchFilter {
            list: ListOptions {
                sort: SortField::Name,
                limit: Some(50),
                cache_results: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let page = vault.management_list(first.clone()).unwrap();
        let token = page.cursor.unwrap();
        let offsets: Vec<_> = (50..size).step_by(50).take(19).collect();
        for (round, cached) in [(1, false), (1, true), (2, true), (2, false)] {
            config.measure(
                "cursor",
                &format!("{}/{round}", if cached { "cached" } else { "scan" }),
                size,
                || (),
                |_| {
                    let mut bytes = 0;
                    for &offset in &offsets {
                        let filter = if cached {
                            SearchFilter {
                                list: ListOptions {
                                    cursor: Some(token.clone()),
                                    offset,
                                    limit: Some(50),
                                    ..Default::default()
                                },
                                ..Default::default()
                            }
                        } else {
                            SearchFilter {
                                list: ListOptions {
                                    sort: SortField::Name,
                                    offset,
                                    limit: Some(50),
                                    ..Default::default()
                                },
                                ..Default::default()
                            }
                        };
                        let page = vault.management_list(filter).unwrap();
                        assert_eq!(page.items.len(), (size - offset).min(50));
                        bytes += serde_json::to_vec(&page).unwrap().len();
                    }
                    black_box(bytes)
                },
            );
        }
        for (round, delta) in [(1, false), (1, true), (2, true), (2, false)] {
            config.measure(
                "refresh",
                &format!("{}/{round}", if delta { "delta" } else { "full" }),
                size,
                || {
                    let mut value = vault.clone();
                    let mut filter = first.clone();
                    filter.list.limit = Some(size.min(1000));
                    let token = value.management_list(filter).unwrap().cursor.unwrap();
                    value
                        .update_typed_entry_with_limit(
                            TypedUpdate::from(EntryUpdate {
                                target: Target::Id(1),
                                update: EntryChanges {
                                    name: Some("A renamed synthetic account".into()),
                                    ..Default::default()
                                },
                                password: None,
                            }),
                            &mut VaultCredentials::default(),
                            0,
                        )
                        .unwrap();
                    (value, token)
                },
                |(value, token)| {
                    if delta {
                        serde_json::to_vec(
                            &value.refresh_list(token, size.min(1000)).unwrap().unwrap(),
                        )
                        .unwrap()
                    } else {
                        serde_json::to_vec(
                            &value
                                .management_list(SearchFilter {
                                    list: ListOptions {
                                        sort: SortField::Name,
                                        limit: Some(size.min(1000)),
                                        include_facets: true,
                                        ..Default::default()
                                    },
                                    ..Default::default()
                                })
                                .unwrap(),
                        )
                        .unwrap()
                    }
                },
            );
        }
        let selected: Vec<_> = (1..=size.min(20)).collect();
        let durable = || {
            let dir = tempfile::tempdir().unwrap();
            let mut value = vault.clone();
            value.store = VaultStore::File {
                directory: dir.path().into(),
                filename: "cursor-bulk-benchmark.enc".into(),
            };
            let mut key = VaultCredentials::Session {
                encryption_key: [42; 32],
                salt: [7; 16],
                kdf: 1,
                memory_kib: 8192,
                iterations: 1,
                parallelism: 1,
            };
            write_vault(&value, &mut key).unwrap();
            (dir, value, key)
        };
        for action in ["tags", "trash"] {
            for (round, bulk) in [(1, false), (1, true), (2, true), (2, false)] {
                config.measure(
                    "bulk",
                    &format!(
                        "{action}/{}/{round}",
                        if bulk { "bulk" } else { "individual" }
                    ),
                    size,
                    durable,
                    |(_, value, key)| {
                        if bulk {
                            value
                                .bulk_edit(
                                    selected.clone(),
                                    value.vault_revision(),
                                    if action == "tags" {
                                        BulkAction::AddTags {
                                            tags: vec!["Bench".into()],
                                        }
                                    } else {
                                        BulkAction::Trash
                                    },
                                    key,
                                )
                                .unwrap();
                        } else {
                            for &id in &selected {
                                if action == "tags" {
                                    value
                                        .update_typed_entry_with_limit(
                                            TypedUpdate {
                                                entry: EntryUpdate {
                                                    target: Target::Id(id),
                                                    update: EntryChanges::default(),
                                                    password: None,
                                                },
                                                kind: None,
                                                add_url: vec![],
                                                remove_url: vec![],
                                                clear_urls: false,
                                                set_fields: vec![],
                                                remove_fields: vec![],
                                                clear_fields: false,
                                                clear_tags: false,
                                                add_tags: vec!["Bench".into()],
                                                remove_tags: vec![],
                                                favorite: None,
                                            },
                                            key,
                                            0,
                                        )
                                        .unwrap();
                                } else {
                                    value.delete_entry(Target::Id(id), key).unwrap();
                                }
                            }
                        }
                        black_box(value.vault_revision())
                    },
                );
            }
        }
    }
}

#[test]
#[ignore = "opt-in initial cursor setup overhead"]
fn cursor_setup_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let vault = fixture(size);
        for (round, cached) in [(1, false), (1, true), (2, true), (2, false)] {
            config.measure(
                "cursor_setup",
                &format!("{}/{round}", if cached { "cached" } else { "scan" }),
                size,
                || vault.clone(),
                |value| {
                    serde_json::to_vec(
                        &value
                            .management_list(SearchFilter {
                                list: ListOptions {
                                    sort: SortField::Name,
                                    limit: Some(50),
                                    include_facets: true,
                                    cache_results: cached,
                                    ..Default::default()
                                },
                                ..Default::default()
                            })
                            .unwrap(),
                    )
                    .unwrap()
                },
            );
        }
    }
}

/// Original search plus original sorting; later references otherwise share modern sorting.
fn cumulative_original(vault: &Vault, filter: SearchFilter) -> ItemPage {
    let items =
        vault.apply_list_options_list_reference(vault.search_items_scalar(&filter), &filter.list);
    ItemPage {
        cursor: None,
        revision: vault.vault_revision(),
        total: items.len(),
        items: items.into_iter().map(|i| vault.summary(i)).collect(),
        facets: None,
    }
}

#[test]
#[ignore = "opt-in cumulative comparison against pre-optimization search and ordering"]
fn cumulative_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let mut vault = fixture(size);
        for (id, item) in &mut vault.data.items {
            item.entry.name = format!("École account {:06}", id.0 * 7919 % size as u64);
            item.metadata.kind = if id.0 % 10 == 0 {
                ItemKind::SecureNote
            } else {
                ItemKind::Login
            };
            item.metadata.favorite = id.0 % 10 == 0;
            item.metadata.tags = vec![if id.0 % 10 == 0 { "Work" } else { "Home" }.into()];
        }
        let mut cases = Vec::from(search_cases());
        cases.push((
            "public_field",
            SearchFilter {
                query: Some("production".into()),
                ..Default::default()
            },
        ));
        cases.push((
            "combined",
            SearchFilter {
                name: Some("account 000099".into()),
                query: Some("missing-account".into()),
                ..Default::default()
            },
        ));
        for (label, options) in [
            (
                "kind_query",
                ListOptions {
                    kind: Some(ItemKind::SecureNote),
                    ..Default::default()
                },
            ),
            (
                "tag_query",
                ListOptions {
                    tags: vec!["work".into()],
                    ..Default::default()
                },
            ),
            (
                "favorite_query",
                ListOptions {
                    favorite: Some(true),
                    ..Default::default()
                },
            ),
        ] {
            cases.push((
                label,
                SearchFilter {
                    query: Some("missing-account".into()),
                    list: options,
                    ..Default::default()
                },
            ));
        }
        cases.push(("id_all", SearchFilter::default()));
        cases.push((
            "name_all",
            SearchFilter {
                list: ListOptions {
                    sort: SortField::Name,
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        cases.push((
            "first_page",
            SearchFilter {
                list: ListOptions {
                    sort: SortField::Name,
                    limit: Some(50),
                    include_facets: true,
                    cache_results: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        for (name, filter) in cases {
            let before = cumulative_original(&vault, filter.clone());
            let after = vault.management_list(filter.clone()).unwrap();
            assert_eq!(before.total, after.total);
            assert_eq!(
                before
                    .items
                    .iter()
                    .take(filter.list.limit.unwrap_or(usize::MAX))
                    .map(|i| i.id)
                    .collect::<Vec<_>>(),
                after.items.iter().map(|i| i.id).collect::<Vec<_>>()
            );
            if filter.list.limit.is_none() {
                assert_eq!(
                    serde_json::to_value(&before).unwrap(),
                    serde_json::to_value(&after).unwrap()
                );
            } else {
                println!(
                    "CUMULATIVE_PAYLOAD {}",
                    serde_json::json!({"size":size,"before_bytes":serde_json::to_vec(&before).unwrap().len(),"after_bytes":serde_json::to_vec(&after).unwrap().len()})
                );
            }
            for (round, old) in [(1, true), (1, false), (2, false), (2, true)] {
                config.measure(
                    "cumulative",
                    &format!(
                        "{}/{name}/{round}",
                        if old { "original" } else { "current" }
                    ),
                    size,
                    || (),
                    |_| {
                        let page = if old {
                            cumulative_original(&vault, black_box(filter.clone()))
                        } else {
                            vault.management_list(black_box(filter.clone())).unwrap()
                        };
                        serde_json::to_vec(&page).unwrap()
                    },
                );
            }
        }
        // Same edit, old complete refresh versus the current already-loaded prefix delta.
        for (round, old) in [(1, true), (1, false), (2, false), (2, true)] {
            config.measure(
                "cumulative",
                &format!(
                    "{}/refresh/{round}",
                    if old { "original" } else { "current" }
                ),
                size,
                || {
                    let mut value = vault.clone();
                    let token = value
                        .management_list(SearchFilter {
                            list: ListOptions {
                                sort: SortField::Name,
                                limit: Some(size.min(1000)),
                                cache_results: true,
                                ..Default::default()
                            },
                            ..Default::default()
                        })
                        .unwrap()
                        .cursor
                        .unwrap();
                    let mut edit = TypedUpdate::from(EntryUpdate {
                        target: Target::Id(1),
                        update: EntryChanges::default(),
                        password: None,
                    });
                    edit.entry.update.name = Some("A renamed synthetic account".into());
                    value
                        .update_typed_entry_with_limit(edit, &mut VaultCredentials::default(), 0)
                        .unwrap();
                    (value, token)
                },
                |(value, token)| {
                    if old {
                        serde_json::to_vec(&cumulative_original(
                            value,
                            SearchFilter {
                                list: ListOptions {
                                    sort: SortField::Name,
                                    ..Default::default()
                                },
                                ..Default::default()
                            },
                        ))
                        .unwrap()
                    } else {
                        serde_json::to_vec(
                            &value.refresh_list(token, size.min(1000)).unwrap().unwrap(),
                        )
                        .unwrap()
                    }
                },
            );
        }
    }
}

#[test]
#[ignore = "opt-in search dispatch regression comparison"]
fn dispatch_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let vault = fixture(size);
        let mut cases = Vec::from(search_cases());
        cases.push(("id_all", SearchFilter::default()));
        cases.push((
            "first_page",
            SearchFilter {
                list: ListOptions {
                    sort: SortField::Name,
                    limit: Some(50),
                    include_facets: true,
                    cache_results: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        cases.push((
            "kind_query",
            SearchFilter {
                query: Some("missing-account".into()),
                list: ListOptions {
                    kind: Some(ItemKind::SecureNote),
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        for (name, filter) in cases {
            let a = vault.search_items_before_dispatch(&filter);
            let b = vault.search_items(&filter);
            assert_eq!(
                a.iter().map(|x| x.entry.id).collect::<Vec<_>>(),
                b.iter().map(|x| x.entry.id).collect::<Vec<_>>()
            );
            for (round, old) in [(1, true), (1, false), (2, false), (2, true)] {
                config.measure(
                    "dispatch",
                    &format!("{}/{name}/{round}", if old { "before" } else { "after" }),
                    size,
                    || (),
                    |_| {
                        let page = if old {
                            vault
                                .management_list_before_dispatch(black_box(filter.clone()))
                                .unwrap()
                        } else {
                            vault.management_list(black_box(filter.clone())).unwrap()
                        };
                        serde_json::to_vec(&page).unwrap()
                    },
                );
            }
        }
    }
}
