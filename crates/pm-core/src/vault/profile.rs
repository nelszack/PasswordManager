//! Fixed-count synthetic workloads for external heap/CPU profilers. These are
//! separate from the adaptive performance benchmarks, whose iteration counts
//! deliberately change with speed and therefore cannot compare allocation totals.
use super::*;
use std::{hint::black_box, time::Instant};

#[test]
#[ignore = "external profiling; PM_PROFILE_CASE=fixture|search_cold|search_warm|audit_warm|mutation|duplicate"]
fn profile_core_paths() {
    let case = std::env::var("PM_PROFILE_CASE").unwrap_or_else(|_| "fixture".into());
    println!(
        "PROFILE layout item={} ssh_cache={} private_key={}",
        std::mem::size_of::<Item>(),
        std::mem::size_of::<ssh_agent::CachedSshKey>(),
        std::mem::size_of::<ssh_key::PrivateKey>()
    );
    println!(
        "PROFILE sparse authenticator={} duo={} search={} metadata={}",
        std::mem::size_of::<Option<Authenticator>>(),
        std::mem::size_of::<Option<DuoRecord>>(),
        std::mem::size_of::<query::CachedSearch>(),
        std::mem::size_of::<EntryMetadata>()
    );
    let mut vault = Vault::from_entries(
        (1..=10_000)
            .map(|id| VaultEntry {
                id,
                name: format!("École account {id:06}"),
                username: Some(format!("person-{id}@example.invalid")),
                password: "synthetic-shared-password".into(),
                url: Some("https://example.invalid/login".into()),
                notes: Some("Synthetic private note".into()),
                ..Default::default()
            })
            .collect(),
        None,
    );
    let filter = SearchFilter {
        query: Some("person-1".into()),
        ..Default::default()
    };
    let iterations = match case.as_str() {
        "fixture" | "search_cold" => 1,
        "search_warm" => {
            black_box(vault.management_list(filter.clone()).unwrap());
            100
        }
        "audit_warm" => {
            black_box(
                vault
                    .audit_snapshot(&AuditOptions::default())
                    .findings(None, None),
            );
            100
        }
        "mutation" | "duplicate" => 100,
        _ => panic!("unknown PM_PROFILE_CASE"),
    };
    let wanted = item_rules::identity_of("missing synthetic", None, None);
    let start = Instant::now();
    for i in 0..iterations {
        match case.as_str() {
            "fixture" => {}
            "search_cold" | "search_warm" => {
                black_box(vault.management_list(filter.clone()).unwrap());
            }
            "audit_warm" => {
                black_box(
                    vault
                        .audit_snapshot(&AuditOptions::default())
                        .findings(None, None),
                );
            }
            "duplicate" => {
                assert_eq!(black_box(vault.duplicate_of(&wanted, None)), None);
            }
            "mutation" => {
                vault
                    .update_typed_entry_with_limit(
                        TypedUpdate::from(EntryUpdate {
                            target: Target::Id(1),
                            update: EntryChanges {
                                name: Some(format!("Synthetic edit {i}")),
                                ..Default::default()
                            },
                            password: None,
                        }),
                        &mut VaultCredentials::default(),
                        10,
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
    }
    println!(
        "PROFILE case={case} items=10000 iterations={iterations} ns/op={}",
        start.elapsed().as_nanos() / iterations
    );
    black_box(vault);
}

/// Repeat one benchmark-shaped workload for `PM_PROFILE_SECS` seconds so an
/// external stack sampler attributes time to a single case.
#[test]
#[ignore = "external profiling; PM_PROFILE_LOOP=<case> PM_PROFILE_SECS=<n>"]
fn profile_loop() {
    let case = std::env::var("PM_PROFILE_LOOP").expect("PM_PROFILE_LOOP");
    let secs: u64 = std::env::var("PM_PROFILE_SECS").map_or(10, |v| v.parse().unwrap());
    let size: usize = std::env::var("PM_PROFILE_SIZE").map_or(10_000, |v| v.parse().unwrap());
    let vault = loop_fixture(size);
    let query = SearchFilter {
        query: Some("person-1".into()),
        ..Default::default()
    };
    let name_filter = SearchFilter {
        name: Some("account 000099".into()),
        ..Default::default()
    };
    let rename = |i: u64| {
        TypedUpdate::from(EntryUpdate {
            target: Target::Id(1),
            update: EntryChanges {
                name: Some(format!("Changed synthetic account {}", i % 2)),
                ..Default::default()
            },
            password: None,
        })
    };
    let key = || VaultCredentials::Session {
        encryption_key: [42; 32],
        salt: [7; 16],
        kdf: 1,
        memory_kib: 8192,
        iterations: 1,
        parallelism: 1,
    };
    let audit_options = AuditOptions::default();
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
    let portable = Zeroizing::new(serde_json::to_string(&document).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let mut durable = vault.clone();
    durable.store = VaultStore::File {
        directory: dir.path().into(),
        filename: "profile.enc".into(),
    };
    let mut durable_key = key();
    write_vault(&durable, &mut durable_key).unwrap();
    println!(
        "PROFILE size_hint={} encoded={}",
        persistence::encoded_size_hint(&vault.data),
        persistence::encode_document(&vault.data, None)
            .unwrap()
            .len()
    );
    let mut audited = vault.clone();
    if case == "audit_one_change" {
        audited.audit_snapshot(&audit_options);
    }
    let deadline = Instant::now() + std::time::Duration::from_secs(secs);
    let mut iterations = 0u64;
    let start = Instant::now();
    while Instant::now() < deadline {
        iterations += 1;
        match case.as_str() {
            "serialize_full" => {
                black_box(persistence::encode_document(&vault.data, None).unwrap());
            }
            "search_cold" => {
                let cold = vault.clone();
                black_box(cold.management_list(query.clone()).unwrap());
            }
            "search_warm" => {
                black_box(vault.management_list(query.clone()).unwrap());
            }
            "search_notes" => {
                black_box(
                    vault
                        .management_list(SearchFilter {
                            notes: Some("private note 9".into()),
                            ..Default::default()
                        })
                        .unwrap(),
                );
            }
            "search_cold_name" => {
                let cold = vault.clone();
                black_box(cold.management_list(name_filter.clone()).unwrap());
            }
            "audit_one_change" => {
                audited
                    .update_typed_entry_with_limit(rename(iterations), &mut key(), 10)
                    .unwrap();
                black_box(audited.audit_snapshot(&audit_options).findings(None, None));
            }
            "mutation_durable" => {
                durable
                    .update_typed_entry_with_limit(rename(iterations), &mut durable_key, 10)
                    .unwrap();
            }
            "export" => {
                let out = tempfile::tempdir().unwrap();
                vault
                    .export(
                        out.path().join("export.json").to_str().unwrap().into(),
                        false,
                    )
                    .unwrap();
            }
            "import_portable" => {
                black_box(import::import_json(&portable, "synthetic.json").unwrap());
            }
            "clone" => {
                black_box(vault.clone());
            }
            _ => panic!("unknown PM_PROFILE_LOOP"),
        }
    }
    println!(
        "PROFILE loop={case} size={size} iterations={iterations} ns/op={}",
        start.elapsed().as_nanos() / u128::from(iterations)
    );
}

/// The same synthetic vault as the performance benchmarks' fixture.
fn loop_fixture(size: usize) -> Vault {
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
