//! Opt-in transaction-storage workloads (docs/development.md "Performance
//! benchmarks").
//! Private temporary directories; cached session keys, so no KDF is measured.
use super::*;
use crate::benchmarks::Config;
use crate::vault::benchmarks::session_key as session;
use std::hint::black_box;

/// The core suite's fixture (crates/pm-core/src/vault/benchmarks.rs), so the
/// numbers here are comparable with its `mutation_durable` baseline.
fn fixture(size: usize, attachments: usize) -> Vault {
    let mut vault = crate::vault::benchmarks::fixture(size);
    // Attachment-heavy: 1 MiB files on the last items, never on item 1.
    for id in (size + 1 - attachments.min(size - 1))..=size {
        vault
            .item_mut(id)
            .unwrap()
            .attachments
            .push(Attachment::inline(
                "synthetic.bin".into(),
                "2026-01-01T00:00:00Z".into(),
                vec![(id % 251) as u8; 1024 * 1024].into(),
            ));
    }
    vault
}
fn stored(vault: &Vault) -> (tempfile::TempDir, Vault, VaultCredentials) {
    let directory = tempfile::tempdir().unwrap();
    let mut value = vault.clone();
    let mut key = session();
    value
        .install_new(directory.path(), "benchmark.enc", &mut key)
        .unwrap();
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
    lookup_vault_in(directory, &mut session(), Some("benchmark.enc"))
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
        {
            let name = |case: &str| format!("log_{case}");
            config.measure(
                "storage",
                &name("mutation_durable"),
                size,
                || stored(&plain),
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
                || stored(&plain),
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
                || stored(&heavy),
                |(_, value, key)| {
                    value
                        .update_typed_entry_with_limit(change(1), key, 10)
                        .unwrap()
                },
            );
            let (directory, _, _) = stored(&plain);
            config.measure(
                "storage",
                &name("unlock_decode"),
                size,
                || (),
                |_| open(directory.path()),
            );
            // A durable import of 1,000 new logins (left for the next audit
            // to score).
            let imported: String = std::iter::once("name,url,username,password\n".to_owned())
                .chain((1..=1000).map(|n| {
                    format!("Imported {n},https://imported-{n}.example.invalid,someone,import-secret-{n}\n")
                }))
                .collect();
            config.measure(
                "storage",
                &name("import_durable"),
                size,
                || stored(&plain),
                |(_, value, key)| {
                    value
                        .import_contents(&imported, ConflictPolicy::Skip, false, None, 10, key)
                        .unwrap()
                },
            );
            // A single edit that changes the password: no score is computed
            // or kept at write time.
            config.measure(
                "storage",
                &name("password_mutation_durable"),
                size,
                || stored(&plain),
                |(_, value, key)| {
                    let mut update = change(1);
                    update.entry.password = Some("Changed-Synthetic-Lantern-4410".into());
                    value
                        .update_typed_entry_with_limit(update, key, 10)
                        .unwrap()
                },
            );
            // The first audit after an unlock, once an earlier session's
            // audit has run: every score is cold in memory.
            black_box(open(directory.path()).audit_snapshot(&AuditOptions::default()));
            config.measure(
                "storage",
                &name("audit_after_unlock"),
                size,
                || open(directory.path()),
                |value| black_box(value.audit_snapshot(&AuditOptions::default())),
            );
            let (heavy_directory, _, _) = stored(&heavy);
            config.measure(
                "storage",
                &name("attachment_unlock_decode"),
                size,
                || (),
                |_| open(heavy_directory.path()),
            );
        }
        // The replay bound: a log of `COMPACT_RECORDS` frames, the most any
        // unlock replays (the next commit compacts). The byte bound is lifted
        // so that a small fixture reaches it too.
        let (directory, mut value, mut key) = stored(&plain);
        compact_bytes_floor(u64::MAX);
        for round in 0..COMPACT_RECORDS {
            let mut update = change(1 + round as usize % size);
            update.entry.update.name = Some(format!("Round {round}"));
            value
                .update_typed_entry_with_limit(update, &mut key, 10)
                .unwrap();
        }
        compact_bytes_floor(MIN_COMPACT_BYTES);
        let manifest =
            read_manifest(&Paths::new(directory.path(), "benchmark.enc"), &mut key).unwrap();
        assert_eq!(manifest.sequence - manifest.base_sequence, COMPACT_RECORDS);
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
            || stored(&plain),
            |(_, value, key)| value.compact_storage(key).unwrap(),
        );
        // Amortized: a full compaction cycle of single-item commits.
        config.measure(
            "storage",
            "log_mutation_cycle_1025",
            size,
            || stored(&plain),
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
                let (directory, mut value, mut key) = stored(&plain);
                value
                    .update_typed_entry_with_limit(change(1), &mut key, 10)
                    .unwrap();
                (directory, value)
            },
            |(_, value)| black_box(value.sync_snapshot().unwrap()),
        );
    }
}
