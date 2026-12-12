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
