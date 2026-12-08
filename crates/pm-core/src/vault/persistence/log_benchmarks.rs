//! Opt-in storage workloads: the single-file writer and transaction storage on
//! identical fixtures in one run (docs/development.md "Performance benchmarks").
//! Private temporary directories; cached session keys, so no KDF is measured.
use super::*;
use crate::benchmarks::Config;
use std::hint::black_box;

/// The core suite's fixture (crates/pm-core/src/vault/benchmarks.rs), so single-file numbers
/// here are comparable with its `mutation_durable` baseline.
fn fixture(size: usize, attachments: usize) -> Vault {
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
    // Attachment-heavy: 1 MiB files on the last items, never on item 1.
    for id in (size + 1 - attachments.min(size - 1))..=size {
        vault.item_mut(id).unwrap().attachments.push(Attachment {
            name: "synthetic.bin".into(),
            added: "2026-01-01T00:00:00Z".into(),
            data: vec![(id % 251) as u8; 1024 * 1024].into(),
        });
    }
    vault
}
fn session() -> VaultCredentials {
    VaultCredentials::Session {
        encryption_key: [42; 32],
        salt: [7; 16],
        kdf: 1,
        memory_kib: 8192,
        iterations: 1,
        parallelism: 1,
    }
}
fn stored(vault: &Vault, migrate: bool) -> (tempfile::TempDir, Vault, VaultCredentials) {
    let directory = tempfile::tempdir().unwrap();
    let mut value = vault.clone();
    value.store = VaultStore::File {
        directory: directory.path().into(),
        filename: "benchmark.enc".into(),
    };
    value.metadata.filename = "benchmark.enc".into();
    let mut key = session();
    write_vault(&value, &mut key).unwrap();
    if migrate {
        value.migrate_storage(&key).unwrap();
    }
    (directory, value, key)
}
fn change(id: usize) -> TypedUpdate {
    TypedUpdate::from(crate::types::EntryUpdate {
        target: Target::Id(id),
        update: EntryChanges {
            name: Some("Changed synthetic account".into()),
            ..Default::default()
        },
        password: None,
    })
}
fn open(directory: &Path) -> Vault {
    lookup_vault_with(directory, &mut session(), Some("benchmark.enc"), true)
        .unwrap()
        .unwrap()
        .1
}

#[test]
#[ignore = "opt-in storage workload; see docs/development.md#performance-benchmarks"]
fn storage_benchmarks() {
    let config = Config::read();
    for &size in &config.sizes {
        let plain = fixture(size, 0);
        let heavy = fixture(size, 20);
        for (layout, migrate) in [("legacy", false), ("log", true)] {
            let name = |case: &str| format!("{layout}_{case}");
            config.measure(
                "storage",
                &name("mutation_durable"),
                size,
                || stored(&plain, migrate),
                |(_, value, key)| {
                    value
                        .update_typed_entry_with_limit(change(1), key, 10)
                        .unwrap()
                },
            );
            config.measure(
                "storage",
                &name("batch_mutation_durable"),
                size,
                || stored(&plain, migrate),
                |(_, value, key)| {
                    value
                        .update_many(vec![change(1), change(size)], key, 10)
                        .unwrap()
                },
            );
            config.measure(
                "storage",
                &name("attachment_mutation_durable"),
                size,
                || stored(&heavy, migrate),
                |(_, value, key)| {
                    value
                        .update_typed_entry_with_limit(change(1), key, 10)
                        .unwrap()
                },
            );
            let (directory, _, _) = stored(&plain, migrate);
            config.measure(
                "storage",
                &name("unlock_decode"),
                size,
                || (),
                |_| open(directory.path()),
            );
            let (heavy_directory, _, _) = stored(&heavy, migrate);
            config.measure(
                "storage",
                &name("attachment_unlock_decode"),
                size,
                || (),
                |_| open(heavy_directory.path()),
            );
        }
        // The replay bound: one frame short of compaction.
        let (directory, mut value, mut key) = stored(&plain, true);
        for round in 0..COMPACT_RECORDS {
            let mut update = change(1 + round as usize % size);
            update.entry.update.name = Some(format!("Round {round}"));
            value
                .update_typed_entry_with_limit(update, &mut key, 10)
                .unwrap();
        }
        config.measure(
            "storage",
            "log_unlock_decode_full_log",
            size,
            || (),
            |_| open(directory.path()),
        );
        config.measure(
            "storage",
            "log_compaction",
            size,
            || stored(&plain, true),
            |(_, value, key)| value.compact_storage(key).unwrap(),
        );
        // Amortized: a full compaction cycle of single-item commits.
        config.measure(
            "storage",
            "log_mutation_cycle_257",
            size,
            || stored(&plain, true),
            |(_, value, key)| {
                for round in 0..=COMPACT_RECORDS {
                    let mut update = change(1);
                    update.entry.update.name = Some(format!("Cycle {round}"));
                    value
                        .update_typed_entry_with_limit(update, key, 10)
                        .unwrap();
                }
            },
        );
        config.measure(
            "storage",
            "log_snapshot_materialize",
            size,
            || {
                let (directory, mut value, mut key) = stored(&plain, true);
                value
                    .update_typed_entry_with_limit(change(1), &mut key, 10)
                    .unwrap();
                (directory, value)
            },
            |(_, value)| black_box(value.sync_path().unwrap()),
        );
    }
}
