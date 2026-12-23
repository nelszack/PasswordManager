//! Transaction storage: replay, crash/fault boundaries, tampering, conversion
//! of portable snapshots, rewrap and rotation, cloud materialization, and
//! every in-repo consumer's behavior.
use super::*;
use crate::vault::test::{key, persist_fixture};
use proptest::prelude::*;

const NEW_PASSWORD: &str = "Cedar-Lantern-Quartz-9274!";

fn fixture(count: usize) -> Vault {
    let mut vault = Vault::from_entries(
        (1..=count)
            .map(|id| VaultEntry {
                id,
                name: format!("Synthetic {id}"),
                username: Some(format!("person-{id}@example.invalid")),
                password: format!("synthetic-secret-{id}").into(),
                notes: Some("synthetic note".into()),
                ..Default::default()
            })
            .collect(),
        None,
    );
    vault.set_test_totp(
        1,
        "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    );
    let item = vault.item_mut(1).unwrap();
    item.history.push(PasswordRevision {
        password: "older-secret".into(),
        changed: Timestamp::now(),
    });
    item.attachments.push(Attachment::inline(
        "synthetic.bin".into(),
        Timestamp::now(),
        vec![7; 300].into(),
    ));
    if count > 1 {
        vault.set_test_trashed(2, "2026-01-01T00:00:00Z");
    }
    vault
}
fn stored(count: usize) -> (tempfile::TempDir, Vault, VaultCredentials) {
    persist_fixture(fixture(count), "vault.enc")
}
/// A directory whose `vault.enc` is a portable snapshot of `count` items (as a
/// cloud download or a picked file leaves it), and the state it holds.
fn portable_at_name(count: usize) -> (tempfile::TempDir, VaultData, Vec<u8>) {
    let directory = tempfile::tempdir().unwrap();
    let data = fixture(count).data;
    let bytes =
        try_encrypt_file_in_place(&mut key(42), encode_document(&data, None).unwrap().to_vec())
            .unwrap();
    fs::write(directory.path().join("vault.enc"), &bytes).unwrap();
    (directory, data, bytes)
}
fn open_with(directory: &Path, mut credentials: VaultCredentials) -> Result<Vault, VaultError> {
    lookup_vault_in(directory, &mut credentials, Some("vault.enc"))
        .map(|found| found.expect("selected vault").1)
}
fn reopen(directory: &Path) -> Result<Vault, VaultError> {
    open_with(directory, key(42))
}
fn rename(vault: &mut Vault, credentials: &mut VaultCredentials, id: usize, name: &str) {
    assert!(
        vault
            .update_typed_entry_with_limit(
                TypedUpdate::from(EntryUpdate {
                    target: Target::Id(id),
                    update: EntryChanges {
                        name: Some(name.into()),
                        ..Default::default()
                    },
                    password: None,
                }),
                credentials,
                10,
            )
            .unwrap()
    );
}
fn add(vault: &mut Vault, credentials: &mut VaultCredentials, name: &str) {
    vault
        .add_typed_entry(
            TypedEntry {
                entry: PasswordEntry {
                    name: name.into(),
                    username: None,
                    password: "added-secret".into(),
                    url: Some("https://added.example.invalid".into()),
                    notes: None,
                    copy: false,
                },
                kind: ItemKind::Login,
                additional_urls: vec![],
                custom_fields: vec![],
                tags: vec![],
                favorite: false,
            },
            credentials,
        )
        .unwrap();
}
fn paths(directory: &Path) -> Paths {
    Paths::new(directory, "vault.enc")
}
fn manifest(directory: &Path) -> Manifest {
    read_manifest(&paths(directory), &mut key(42)).unwrap()
}
fn generation_files(directory: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(paths(directory).root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".checkpoint") || n.ends_with(".log") || n == "strength")
        .collect();
    names.sort();
    names
}
fn portable(vault: &Vault) -> u64 {
    encode_document(&vault.data, None).unwrap().len() as u64
}

#[test]
fn a_portable_snapshot_at_a_vault_name_converts_on_its_first_unlock() {
    let (directory, data, original) = portable_at_name(20);
    assert!(matches!(
        open_with(directory.path(), key(43)),
        Err(VaultError::WrongKey)
    ));
    assert_eq!(
        fs::read(directory.path().join("vault.enc")).unwrap(),
        original,
        "a failed unlock converts nothing"
    );
    let vault = reopen(directory.path()).unwrap();
    assert_eq!(vault.data, data);
    let manifest_bytes = fs::read(directory.path().join("vault.enc")).unwrap();
    assert!(manifest_bytes.len() < 1024, "the manifest stays small");
    assert!(crate::encryption::is_storage_manifest(&manifest_bytes));
    // Older binaries and single-file readers reject the manifest outright.
    assert!(decrypt_file(&mut key(42), &manifest_bytes).is_err());
    let header = crate::encryption::validate_vault_header(&manifest_bytes).unwrap_err();
    assert!(header.contains("local storage"), "{header}");
    // The original bytes are the cloud snapshot, so a binding stays current.
    let snapshot = vault.sync_path().unwrap();
    assert_eq!(snapshot, directory.path().join("vault.snapshot"));
    assert_eq!(fs::read(&snapshot).unwrap(), original);
    assert_eq!(manifest(directory.path()).portable_len(), portable(&vault));
    // Later unlocks open the layout; no other vault file appeared.
    assert_eq!(reopen(directory.path()).unwrap().data, data);
    assert_eq!(
        crate::file::list_vault_files(directory.path()).unwrap(),
        ["vault.enc"]
    );
}

#[test]
fn every_mutation_appends_one_frame_and_replays_exactly() {
    let (directory, mut vault, mut credentials) = stored(20);
    let checkpoint = generation_files(directory.path());
    let mut committed = 0;
    type Step = Box<dyn Fn(&mut Vault, &mut VaultCredentials)>;
    let mut steps: Vec<Step> = vec![
        Box::new(|v, c| rename(v, c, 3, "Renamed")),
        Box::new(|v, c| add(v, c, "Added")),
        Box::new(|v, c| assert!(v.delete_entry(Target::Id(4), c).unwrap())),
        Box::new(|v, c| {
            let rename = |id| {
                TypedUpdate::from(EntryUpdate {
                    target: Target::Id(id),
                    update: EntryChanges {
                        name: Some(format!("Batch {id}")),
                        ..Default::default()
                    },
                    password: Some("batch-secret".into()),
                })
            };
            assert!(v.update_many(vec![rename(5), rename(6)], c, 10).unwrap());
        }),
        Box::new(|v, c| assert!(v.purge_trash(None, c).unwrap())),
        // A 70 kB attachment is a blob: its frame stays small.
        Box::new(|v, c| {
            v.add_attachment(
                &Target::Id(7),
                "big.bin",
                Zeroizing::new(vec![9; 70_000]),
                c,
            )
            .unwrap()
        }),
        Box::new(|v, c| {
            assert!(
                v.update_typed_entry_with_limit(
                    TypedUpdate::from(EntryUpdate {
                        target: Target::Id(8),
                        update: EntryChanges {
                            notes: Some("n".repeat(70_000).into()),
                            ..Default::default()
                        },
                        password: None,
                    }),
                    c,
                    10,
                )
                .unwrap()
            )
        }),
        Box::new(|v, c| {
            v.remove_attachment(&Target::Id(1), "synthetic.bin", c)
                .unwrap()
        }),
    ];
    for (sequence, step) in steps.iter_mut().enumerate() {
        step(&mut vault, &mut credentials);
        let manifest = manifest(directory.path());
        assert_eq!(manifest.sequence, sequence as u64 + 1);
        let length = manifest.position + manifest.tail.len() as u64;
        assert!(length > committed);
        committed = length;
        assert_eq!(manifest.portable_len(), portable(&vault));
        assert_eq!(generation_files(directory.path()), checkpoint, "no rewrite");
        assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
    }
    // The 70 kB notes frame spilled the tail to the log file; later frames
    // ride in the manifest again, and replay spans both.
    let manifest = manifest(directory.path());
    assert!(manifest.position > 0 && !manifest.tail.is_empty());
}

#[test]
fn compaction_bounds_the_log_and_removes_superseded_generations() {
    // A small vault reaches the byte floor first: it compacts before the
    // frame bound, once the log holds `MIN_COMPACT_BYTES`.
    let (directory, mut vault, mut credentials) = stored(3);
    let mut round = 0;
    while manifest(directory.path()).base_sequence == 0 {
        let before = manifest(directory.path());
        rename(&mut vault, &mut credentials, 3, &format!("Round {round}"));
        round += 1;
        if manifest(directory.path()).base_sequence != 0 {
            let frames = before.sequence - before.base_sequence;
            assert!(frames < COMPACT_RECORDS, "{frames}");
            assert!(before.position + before.tail.len() as u64 >= MIN_COMPACT_BYTES);
        }
    }
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);

    // The frame bound, with that floor lifted.
    compact_bytes_floor(u64::MAX);
    let (directory, mut vault, mut credentials) = stored(3);
    let first = generation_files(directory.path());
    for round in 0..=COMPACT_RECORDS {
        rename(&mut vault, &mut credentials, 3, &format!("Round {round}"));
    }
    let current = manifest(directory.path());
    // A compacting commit writes no frame: it becomes the new base.
    assert_eq!(current.sequence, COMPACT_RECORDS);
    assert_eq!(current.base_sequence, COMPACT_RECORDS);
    assert_eq!(current.revision, vault.data.revision);
    assert_eq!(
        (current.position, current.tail.len()),
        (0, 0),
        "the compacting commit is the checkpoint"
    );
    let second = generation_files(directory.path());
    assert_eq!(second.len(), 2);
    assert!(first.iter().all(|name| !second.contains(name)));
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
    rename(&mut vault, &mut credentials, 1, "After compaction");
    vault.compact_storage(&mut credentials).unwrap();
    let compacted = manifest(directory.path());
    assert_eq!(
        (compacted.position, compacted.revision),
        (0, vault.data.revision)
    );
    assert!(
        generation_files(directory.path())
            .iter()
            .all(|n| !second.contains(n))
    );
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}

#[test]
fn rekey_rewraps_the_data_key_without_rewriting_any_data() {
    let (directory, mut vault, mut credentials) = stored(4);
    let old = PasswordType::Password("Harbor-Violet-Ember-6153!".into());
    vault.rekey(&mut credentials, old.clone()).unwrap();
    rename(&mut vault, &mut credentials, 3, "Before rekey");
    let before = manifest(directory.path());
    let files = generation_files(directory.path());
    let bytes: Vec<_> = files
        .iter()
        .map(|name| fs::read(paths(directory.path()).root.join(name)).unwrap())
        .collect();
    let snapshot = vault.sync_snapshot().unwrap();
    vault
        .rekey(
            &mut credentials,
            PasswordType::Password(NEW_PASSWORD.into()),
        )
        .unwrap();
    let new_key = || VaultCredentials::from(PasswordType::Password(NEW_PASSWORD.into()));
    assert!(
        matches!(
            open_with(directory.path(), old.into()),
            Err(VaultError::WrongKey)
        ),
        "the old credential no longer opens it"
    );
    let reopened = open_with(directory.path(), new_key()).unwrap();
    assert_eq!(reopened.data, vault.data);
    // Same data key, epoch and generation; one empty frame records the change.
    let after = read_manifest(&paths(directory.path()), &mut new_key()).unwrap();
    assert_eq!(
        (after.epoch, after.generation, after.base_sequence),
        (before.epoch, before.generation, before.base_sequence)
    );
    assert_eq!(after.sequence, before.sequence + 1);
    assert_eq!(generation_files(directory.path()), files);
    for (name, bytes) in files.iter().zip(&bytes) {
        assert_eq!(
            &fs::read(paths(directory.path()).root.join(name)).unwrap(),
            bytes,
            "{name} untouched"
        );
    }
    // The next sync snapshot carries the new key block for other devices.
    let next = vault.sync_snapshot().unwrap();
    assert_ne!(next, snapshot);
    assert!(decrypt_file(&mut new_key(), &next).is_ok());
    assert!(decrypt_file(&mut key(42), &next).is_ok(), "same data key");
    // Mutations continue under the new key block.
    rename(&mut vault, &mut credentials, 3, "After rekey");
    assert_eq!(
        open_with(directory.path(), new_key()).unwrap().data,
        vault.data
    );
}

#[test]
fn rotation_rewrites_every_generation_under_a_new_data_key_and_epoch() {
    let (directory, mut vault, mut credentials) = stored(4);
    let password = PasswordType::Password(NEW_PASSWORD.into());
    vault.rekey(&mut credentials, password.clone()).unwrap();
    let old_session = credentials.clone();
    // Strength scores kept under the old data key.
    vault.audit_snapshot(&AuditOptions::default());
    let strength = paths(directory.path()).strength();
    let old_scores = fs::read(&strength).unwrap();
    let before = (
        read_manifest(&paths(directory.path()), &mut password.clone().into()).unwrap(),
        generation_files(directory.path()),
    );
    // Rotation needs the vault's own credential, not just an open session.
    let wrong = PasswordType::Password("Wrong-Lantern-Quartz-9274!".into());
    assert!(vault.rotate_data_key(&mut credentials, &wrong).is_err());
    assert!(crate::encryption::same_data_key(&credentials, &old_session));
    vault.rotate_data_key(&mut credentials, &password).unwrap();
    assert!(!crate::encryption::same_data_key(
        &credentials,
        &old_session
    ));
    let after = read_manifest(&paths(directory.path()), &mut password.clone().into()).unwrap();
    assert_ne!(after.epoch, before.0.epoch);
    assert!(
        generation_files(directory.path())
            .iter()
            .all(|n| !before.1.contains(n)),
        "every object under the old data key is gone"
    );
    assert!(before.1.contains(&"strength".to_owned()) && !strength.exists());
    assert_eq!(
        open_with(directory.path(), password.clone().into())
            .unwrap()
            .data,
        vault.data
    );
    // The old data key opens neither the layout nor new snapshots.
    let mut stale = old_session;
    assert!(read_manifest(&paths(directory.path()), &mut stale).is_err());
    let snapshot = vault.sync_snapshot().unwrap();
    assert!(decrypt_file(&mut stale, &snapshot).is_err());
    rename(&mut vault, &mut credentials, 3, "After rotation");
    assert_eq!(
        open_with(directory.path(), password.clone().into())
            .unwrap()
            .data,
        vault.data
    );
    // A rotation interrupted before its collection leaves the old scores;
    // the next compaction's collection removes them, and keeps scores
    // sealed for the current epoch.
    fs::write(&strength, &old_scores).unwrap();
    vault.compact_storage(&mut credentials).unwrap();
    assert!(!strength.exists());
    let reopened = open_with(directory.path(), password.into()).unwrap();
    reopened.audit_snapshot(&AuditOptions::default());
    let current = fs::read(&strength).unwrap();
    vault.compact_storage(&mut credentials).unwrap();
    assert_eq!(fs::read(&strength).unwrap(), current);
}

#[test]
fn tampered_truncated_reordered_and_foreign_files_fail_closed() {
    spill_frames(0);
    let (directory, mut vault, mut credentials) = stored(6);
    for id in 3..6 {
        rename(&mut vault, &mut credentials, id, &format!("Edited {id}"));
    }
    let (other, mut other_vault, mut other_credentials) = stored(6);
    rename(&mut other_vault, &mut other_credentials, 3, "Other vault");
    let layout = paths(directory.path());
    let current = manifest(directory.path());
    let log = layout.log(&current);
    let checkpoint = layout.checkpoint(&current);
    let original_log = fs::read(&log).unwrap();
    let first = 8 + u64::from_be_bytes(original_log[..8].try_into().unwrap()) as usize;
    let second =
        first + 8 + u64::from_be_bytes(original_log[first..first + 8].try_into().unwrap()) as usize;
    let mut swapped = original_log[first..second].to_vec();
    swapped.extend_from_slice(&original_log[..first]);
    swapped.extend_from_slice(&original_log[second..]);
    let flip = |bytes: &[u8], at: usize| {
        let mut bytes = bytes.to_vec();
        bytes[at] ^= 1;
        bytes
    };
    let other_paths = paths(other.path());
    let other_manifest = manifest(other.path());
    let cases: Vec<(&PathBuf, Vec<u8>)> = vec![
        (
            &layout.manifest,
            flip(&fs::read(&layout.manifest).unwrap(), 60),
        ),
        (&layout.manifest, fs::read(&other_paths.manifest).unwrap()),
        (&checkpoint, flip(&fs::read(&checkpoint).unwrap(), 100)),
        (
            &checkpoint,
            fs::read(other_paths.checkpoint(&other_manifest)).unwrap(),
        ),
        (&log, flip(&original_log, 3)),
        (&log, flip(&original_log, first + 40)),
        (&log, original_log[..original_log.len() - 1].to_vec()),
        (&log, swapped),
        (&log, Vec::new()),
    ];
    for (index, (path, bytes)) in cases.into_iter().enumerate() {
        let saved = fs::read(path).unwrap();
        fs::write(path, bytes).unwrap();
        assert!(reopen(directory.path()).is_err(), "case {index} opened");
        fs::write(path, saved).unwrap();
        assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
    }
    fs::remove_file(&checkpoint).unwrap();
    assert!(reopen(directory.path()).is_err());
}

#[test]
fn uncommitted_tail_bytes_are_ignored_then_truncated_before_the_next_append() {
    spill_frames(0);
    let (directory, mut vault, mut credentials) = stored(4);
    rename(&mut vault, &mut credentials, 3, "Committed");
    let log = paths(directory.path()).log(&manifest(directory.path()));
    let mut file = OpenOptions::new().append(true).open(&log).unwrap();
    file.write_all(&[0xff; 77]).unwrap();
    drop(file);
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
    rename(&mut vault, &mut credentials, 3, "After torn tail");
    assert_eq!(
        fs::metadata(&log).unwrap().len(),
        manifest(directory.path()).position
    );
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}

#[test]
fn stale_sessions_replayed_manifests_and_concurrent_writers_are_refused() {
    let (directory, mut vault, mut credentials) = stored(4);
    let mut other = reopen(directory.path()).unwrap();
    let mut other_credentials = key(42);
    rename(&mut vault, &mut credentials, 3, "First writer");
    let before = other.data.clone();
    let error = other
        .delete_entry(Target::Id(3), &mut other_credentials)
        .unwrap_err();
    assert!(matches!(error, VaultError::Conflict(_)), "{error}");
    assert_eq!(other.data, before);
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);

    // A replayed older manifest is detected within the session...
    let older = fs::read(directory.path().join("vault.enc")).unwrap();
    let older_revision = vault.data.revision;
    rename(&mut vault, &mut credentials, 3, "Second write");
    fs::write(directory.path().join("vault.enc"), &older).unwrap();
    let error = vault
        .delete_entry(Target::Id(4), &mut credentials)
        .unwrap_err();
    assert!(matches!(error, VaultError::Conflict(_)), "{error}");
    // ...but after a restart it is indistinguishable from a real older state
    // (documented: no self-contained format detects whole-state rollback).
    assert_eq!(
        reopen(directory.path()).unwrap().data.revision,
        older_revision
    );

    // A concurrent writer holding the layout lock blocks commits.
    let (directory, mut vault, mut credentials) = stored(4);
    let held = fs::File::open(paths(directory.path()).root.join("lock")).unwrap();
    held.lock().unwrap();
    let error =
        with_lock_attempts(0, || vault.delete_entry(Target::Id(3), &mut credentials)).unwrap_err();
    assert!(matches!(error, VaultError::Conflict(_)), "{error}");
    held.unlock().unwrap();
    assert!(vault.delete_entry(Target::Id(3), &mut credentials).unwrap());
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}

#[derive(Clone, Copy, Debug)]
enum Scenario {
    /// A transaction whose frame stays in the manifest.
    Embed,
    /// A transaction whose frame spills to the log file.
    Append,
    Compact,
    Rekey,
    Rotate,
    /// Converting a portable snapshot on its first unlock.
    Convert,
    Cloud,
    /// Adding an attachment: a new blob is published before the commit.
    Attach,
    /// Removing the only reference to a blob: it is swept after the commit.
    Detach,
}

/// Every attachment of `vault` reads and verifies from its blob.
fn every_attachment_reads(vault: &Vault, label: &str) {
    for item in vault.data.items.values() {
        for attachment in &item.attachments {
            assert!(
                attachment.content.reference().is_some(),
                "{label}: inline content"
            );
            attachment
                .content
                .read()
                .unwrap_or_else(|error| panic!("{label}: {}: {error}", attachment.name));
        }
    }
}

/// Inject a failure at every storage boundary of each operation. The disk
/// always opens as exactly the old or the new state, memory matches what was
/// reported, and the same session can keep working afterwards.
#[test]
fn every_storage_fault_boundary_leaves_one_complete_old_or_new_state() {
    for scenario in [
        Scenario::Embed,
        Scenario::Append,
        Scenario::Compact,
        Scenario::Rekey,
        Scenario::Rotate,
        Scenario::Convert,
        Scenario::Cloud,
        Scenario::Attach,
        Scenario::Detach,
    ] {
        let mut boundaries = None;
        let mut at = 0;
        spill_frames(match scenario {
            Scenario::Append => 0,
            _ => MAX_TAIL_BYTES,
        });
        while boundaries.is_none_or(|count| at <= count) {
            let (directory, mut vault, mut credentials) = match scenario {
                Scenario::Convert => {
                    let (directory, data, _) = portable_at_name(5);
                    let mut vault = Vault::memory();
                    vault.data = data;
                    (directory, vault, key(42))
                }
                _ => stored(5),
            };
            if let Scenario::Rotate = scenario {
                vault
                    .rekey(
                        &mut credentials,
                        PasswordType::Password(NEW_PASSWORD.into()),
                    )
                    .unwrap();
            }
            let old = vault.data.clone();
            let mut remote = old.clone();
            remote.revision += 3;
            remote.items.get_mut(&ItemId(3)).unwrap().entry.name = "Cloud".into();
            let remote_bytes = try_encrypt_file_in_place(
                &mut key(42),
                encode_document(&remote, None).unwrap().to_vec(),
            )
            .unwrap();
            let fault = boundaries.map(|_| at);
            let (result, reached) = with_storage_fault(fault, || match scenario {
                Scenario::Embed | Scenario::Append => vault
                    .delete_entry(Target::Id(3), &mut credentials)
                    .map(drop),
                Scenario::Attach => vault.add_attachment(
                    &Target::Id(3),
                    "added.bin",
                    Zeroizing::new(vec![3; 4096]),
                    &mut credentials,
                ),
                Scenario::Detach => {
                    vault.remove_attachment(&Target::Id(1), "synthetic.bin", &mut credentials)
                }
                Scenario::Compact => vault.compact_storage(&mut credentials),
                Scenario::Rekey => vault.rekey(
                    &mut credentials,
                    PasswordType::Password(NEW_PASSWORD.into()),
                ),
                Scenario::Rotate => vault.rotate_data_key(
                    &mut credentials,
                    &PasswordType::Password(NEW_PASSWORD.into()),
                ),
                Scenario::Convert => reopen(directory.path()).map(|opened| vault = opened),
                Scenario::Cloud => vault.apply_prepared_cloud(
                    &mut credentials,
                    sync::PreparedCloud {
                        data: remote.clone(),
                        bytes: remote_bytes.clone(),
                        credentials: key(42),
                    },
                ),
            });
            let committed = result.as_ref().map_or_else(VaultError::committed, |_| true);
            let new_credential = matches!(scenario, Scenario::Rekey if committed)
                || matches!(scenario, Scenario::Rotate);
            let label = format!("{scenario:?} fault {fault:?}: {result:?}");
            if fault.is_none() {
                result.unwrap();
                boundaries = Some(reached);
                continue;
            }
            at += 1;
            let open_disk = || match new_credential {
                true => open_with(
                    directory.path(),
                    PasswordType::Password(NEW_PASSWORD.into()).into(),
                ),
                false => reopen(directory.path()),
            };
            let disk =
                open_disk().unwrap_or_else(|error| panic!("{label}: reopen failed: {error}"));
            assert_eq!(disk.data, vault.data, "{label}");
            every_attachment_reads(&disk, &label);
            if !committed {
                assert_eq!(vault.data, old, "{label}");
            }
            if let Scenario::Convert = scenario {
                // An interrupted conversion converts on the next unlock.
                vault = disk;
            }
            // The session recovers without reopening.
            rename(&mut vault, &mut credentials, 4, "Recovered");
            let disk = open_disk().unwrap();
            assert_eq!(disk.data, vault.data, "{label}: after recovery");
            every_attachment_reads(&disk, &label);
            every_attachment_reads(&vault, &label);
        }
        let minimum = match scenario {
            Scenario::Embed | Scenario::Rekey | Scenario::Detach => 4,
            _ => 8,
        };
        assert!(
            boundaries.unwrap() >= minimum,
            "{scenario:?} has injectable boundaries"
        );
    }
}

#[test]
fn cloud_snapshots_are_portable_stable_and_invalidated_before_commits() {
    let (directory, mut vault, mut credentials) = stored(6);
    vault.sync_snapshot().unwrap();
    rename(&mut vault, &mut credentials, 3, "Local");
    let snapshot = paths(directory.path()).snapshot;
    assert_eq!(
        fs::metadata(&snapshot).unwrap().len(),
        0,
        "invalidated by the commit"
    );
    let first = vault.sync_snapshot().unwrap();
    let decoded = decode_document(&decrypt_file(&mut key(42), &first).unwrap()).unwrap();
    assert_eq!(
        decoded, vault.data,
        "materialization equals the portable format"
    );
    assert_eq!(vault.sync_snapshot().unwrap(), first, "stable bytes");
    // The cache survives a restart: no spurious re-encryption for sync.
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(reopened.sync_snapshot().unwrap(), first);
    // A forged cache record is not trusted.
    fs::write(paths(directory.path()).snapshot_cache(), [0; 72]).unwrap();
    let regenerated = vault.sync_snapshot().unwrap();
    assert_ne!(regenerated, first);
    assert_eq!(
        decode_document(&decrypt_file(&mut key(42), &regenerated).unwrap()).unwrap(),
        vault.data
    );

    // Applying a newer cloud snapshot commits it and keeps its exact bytes.
    let mut remote = vault.data.clone();
    remote.revision += 2;
    remote.items.get_mut(&ItemId(4)).unwrap().entry.name = "Cloud".into();
    let bytes = try_encrypt_file_in_place(
        &mut key(42),
        encode_document(&remote, None).unwrap().to_vec(),
    )
    .unwrap();
    vault.apply_cloud(&mut credentials, &bytes).unwrap();
    assert_eq!(vault.data, remote);
    assert_eq!(vault.sync_snapshot().unwrap(), bytes);
    assert_eq!(reopen(directory.path()).unwrap().data, remote);
    let mut older = remote.clone();
    older.revision -= 1;
    let rollback = try_encrypt_file_in_place(
        &mut key(42),
        encode_document(&older, None).unwrap().to_vec(),
    )
    .unwrap();
    assert!(vault.apply_cloud(&mut credentials, &rollback).is_err());
    assert_eq!(reopen(directory.path()).unwrap().data, remote);
    // Locking wipes the cached credentials: nothing can be materialized.
    vault.zeroize();
    assert!(vault.sync_snapshot().is_err());
}

#[test]
fn encrypted_backups_restore_as_new_transaction_storage() {
    crate::file::init_test_data_dir();
    let (directory, mut vault, mut credentials) = stored(5);
    vault
        .add_attachment(
            &Target::Id(3),
            "later.bin",
            Zeroizing::new(vec![3; 2048]),
            &mut credentials,
        )
        .unwrap();
    let backup = directory.path().join("vault.backup");
    let error = vault
        .encrypted_backup(
            directory.path().join("vault.enc").display().to_string(),
            &mut PasswordType::Password(NEW_PASSWORD.into()),
            true,
        )
        .unwrap_err();
    assert!(error.to_string().contains("active vault"), "{error}");
    vault
        .encrypted_backup(
            backup.display().to_string(),
            &mut PasswordType::Password(NEW_PASSWORD.into()),
            false,
        )
        .unwrap();
    let filename = crate::vault::restore_encrypted_backup(
        backup.to_str().unwrap(),
        &mut PasswordType::Password(NEW_PASSWORD.into()),
    )
    .unwrap();
    let mut restored_key = VaultCredentials::from(PasswordType::Password(NEW_PASSWORD.into()));
    let (_, restored) = lookup_vault_in(&data_dir(), &mut restored_key, Some(&filename))
        .unwrap()
        .unwrap();
    assert_eq!(restored.data.items, vault.data.items);
    let restored_paths = Paths::new(&data_dir(), &filename);
    assert!(
        restored_paths.root.is_dir(),
        "restores are stored, never single files"
    );
    drop(restored);
    remove_transaction_storage(&data_dir(), &filename).unwrap();
    fs::remove_file(&restored_paths.manifest).unwrap();
}

#[test]
fn deleting_a_vault_removes_its_whole_layout() {
    crate::file::init_test_data_dir();
    let mut created = None;
    let mut credentials = VaultCredentials::from(PasswordType::Password(NEW_PASSWORD.into()));
    let filename = create_vault(&mut created, &mut credentials, false).unwrap();
    let mut vault = created.unwrap();
    add(&mut vault, &mut credentials, "Doomed");
    add(&mut vault, &mut credentials, "Doomed too");
    vault.sync_snapshot().unwrap();
    let paths = Paths::new(&data_dir(), &filename);
    assert!(paths.root.is_dir() && paths.snapshot.is_file());
    drop(vault);
    delete_vault(
        PasswordType::Password(NEW_PASSWORD.into()),
        false,
        Some(&filename),
    )
    .unwrap();
    assert!(!paths.manifest.exists() && !paths.root.exists() && !paths.snapshot.exists());
}

#[test]
fn the_portable_size_limit_applies_exactly_as_for_single_file_vaults() {
    let (directory, mut vault, mut credentials) = stored(18);
    for id in [3, 5] {
        vault
            .add_attachment(
                &Target::Id(id),
                "large.bin",
                Zeroizing::new(vec![1; 70_000]),
                &mut credentials,
            )
            .unwrap();
        assert_eq!(manifest(directory.path()).portable_len(), portable(&vault));
    }
    let size = portable(&vault) + crate::encryption::ENCRYPTED_FILE_OVERHEAD as u64;
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            super::super::TEST_MAX_VAULT_BYTES.set(self.0);
        }
    }
    let _restore = Restore(super::super::TEST_MAX_VAULT_BYTES.replace(size));
    let before = vault.data.clone();
    let error = vault
        .update_typed_entry_with_limit(
            TypedUpdate::from(EntryUpdate {
                target: Target::Id(6),
                update: EntryChanges {
                    notes: Some("grows past the limit".into()),
                    ..Default::default()
                },
                password: None,
            }),
            &mut credentials,
            10,
        )
        .unwrap_err();
    assert!(matches!(error, VaultError::Validation(_)), "{error}");
    assert_eq!(vault.data, before);
    assert_eq!(reopen(directory.path()).unwrap().data, before);
    // Shrinking stays allowed at the limit.
    assert!(vault.purge_trash(Some(2), &mut credentials).unwrap());
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    /// Log replay equals the in-memory model through arbitrary sequences of
    /// inserts, edits, trash, purges, batches, compactions, and reopens.
    #[test]
    fn replay_matches_the_in_memory_model(
        ops in proptest::collection::vec((0u8..7, 1usize..40), 1..48),
        limit in prop_oneof![Just(0), Just(2048), Just(MAX_TAIL_BYTES)],
    ) {
        spill_frames(limit);
        let (directory, mut vault, mut credentials) = stored(3);
        for (index, (op, pick)) in ops.into_iter().enumerate() {
            let ids: Vec<usize> = vault.data.items.keys().map(|id| id.0 as usize).collect();
            if ids.is_empty() {
                add(&mut vault, &mut credentials, &format!("Refill {index}"));
                continue;
            }
            let id = ids[pick % ids.len()];
            let active = vault.item(id).is_some_and(Item::active);
            match op {
                0 => add(&mut vault, &mut credentials, &format!("Model {index}")),
                1 if active => rename(&mut vault, &mut credentials, id, &format!("Edit {index}")),
                2 if active => { vault.delete_entry(Target::Id(id), &mut credentials).unwrap(); }
                3 => { vault.purge_trash(None, &mut credentials).unwrap(); }
                4 => {
                    let targets: Vec<_> = ids.iter().filter(|id| vault.item(**id).is_some_and(Item::active)).take(3).copied().collect();
                    if !targets.is_empty() {
                        let base = vault.data.revision;
                        vault.bulk_edit(targets, base, crate::types::BulkAction::Trash, &mut credentials).unwrap();
                    }
                }
                5 => vault.compact_storage(&mut credentials).unwrap(),
                _ => {
                    let reopened = reopen(directory.path()).unwrap();
                    prop_assert_eq!(&reopened.data, &vault.data);
                    vault = reopened;
                    credentials = key(42);
                }
            }
        }
        prop_assert_eq!(&reopen(directory.path()).unwrap().data, &vault.data);
        prop_assert_eq!(manifest(directory.path()).portable_len(), portable(&vault));
        let snapshot = vault.sync_snapshot().unwrap();
        prop_assert_eq!(&decode_document(&decrypt_file(&mut key(42), &snapshot).unwrap()).unwrap(), &vault.data);
    }
}

/// A cache record from before sync protocol 2 (a bare digest, vouching for
/// an unpadded snapshot other v2 devices cannot open) is never trusted: the
/// snapshot is regenerated in the padded v2 format.
#[test]
fn a_pre_v2_snapshot_cache_is_regenerated() {
    let (directory, vault, credentials) = stored(6);
    vault.sync_snapshot().unwrap();
    let paths = paths(directory.path());
    let manifest = manifest(directory.path());
    // Exactly what a #105-era release wrote: the snapshot, and a record
    // sealing only its digest under the cache key, bound to this commit.
    let old = b"unpadded pre-v2 snapshot".to_vec();
    fs::write(&paths.snapshot, &old).unwrap();
    let cache_key = storage_key(&credentials, Purpose::StorageSnapshotCache, &manifest).unwrap();
    let record = seal_storage(
        &cache_key,
        &aad(
            &manifest,
            KIND_SNAPSHOT,
            manifest.sequence,
            &manifest.digest,
        ),
        &digest(&[&old]),
    )
    .unwrap();
    fs::write(paths.snapshot_cache(), record).unwrap();
    assert_eq!(vault.sync_state().unwrap().cached, None, "never trusted");
    let regenerated = vault.sync_snapshot().unwrap();
    assert_ne!(regenerated, old);
    assert_eq!(
        decode_document(&decrypt_file(&mut key(42), &regenerated).unwrap()).unwrap(),
        vault.data
    );
    // And the regenerated cache is trusted from then on, named by its
    // cloud version.
    assert_eq!(vault.sync_snapshot().unwrap(), regenerated);
    assert_eq!(
        vault.sync_state().unwrap().cached,
        Some((crate::cloud::version(&regenerated), regenerated.len()))
    );
}

fn unlocked(directory: &Path, credential: &PasswordType) -> (Vault, VaultCredentials) {
    let mut credentials = VaultCredentials::from(credential.clone());
    let (_, vault) = lookup_vault_in(directory, &mut credentials, Some("vault.enc"))
        .unwrap()
        .unwrap();
    (vault, credentials)
}

/// A rotation commits the previous data key's sync write key in the same
/// manifest replacement: at every storage fault (a full disk, a crash), the
/// vault on disk either still holds the old data key, or the new one and
/// the old write key, never the new key alone.
#[test]
fn a_rotation_keeps_the_previous_write_key_in_the_same_commit() {
    let password = PasswordType::Password(NEW_PASSWORD.into());
    let mut fault = 0;
    loop {
        let (directory, mut vault, mut credentials) = stored(4);
        vault.rekey(&mut credentials, password.clone()).unwrap();
        let old_session = credentials.clone();
        let previous = crate::vault::write_key(&credentials, &vault.data.vault_id).unwrap();
        let (_, reached) = with_storage_fault(Some(fault), || {
            vault.rotate_data_key(&mut credentials, &password)
        });
        let (reopened, session) = unlocked(directory.path(), &password);
        let kept = reopened.store.write_keys().unwrap();
        if crate::encryption::same_data_key(&session, &old_session) {
            assert!(kept.is_empty(), "fault {fault}: no rotation, no history");
        } else {
            assert_eq!(
                kept.first().map(|key| **key),
                Some(*previous),
                "fault {fault}: a committed rotation keeps the previous write key"
            );
        }
        if reached <= fault {
            assert!(!crate::encryption::same_data_key(&session, &old_session));
            break;
        }
        fault += 1;
    }
    assert!(fault > 3, "the rotation crossed several storage boundaries");
}

#[test]
fn write_key_history_is_bounded_pruned_on_confirmation_and_never_printed() {
    let ids: Vec<[u8; 32]> = (1..=MAX_WRITE_KEYS as u8).map(|n| [n; 32]).collect();
    let mut history = WriteKeys::default();
    for key in &ids {
        history.push(key).unwrap();
    }
    // Full: no key is ever evicted, since the server may hold any of them.
    assert!(matches!(
        history.push(&[200; 32]),
        Err(VaultError::Conflict(_))
    ));
    history.push(&ids[0]).unwrap();
    let kept = history.keys();
    assert_eq!(kept.len(), MAX_WRITE_KEYS);
    assert_eq!(*kept[0], ids[0], "newest first, without duplicates");
    assert_eq!(*kept[MAX_WRITE_KEYS - 1], ids[1]);
    let ids: Vec<[u8; 32]> = (1..=MAX_WRITE_KEYS)
        .map(|n| *kept[MAX_WRITE_KEYS - n])
        .collect();
    let printed = format!("{history:?}");
    assert!(!printed.contains(&hex::encode(ids[15])));
    assert!(!printed.contains(&format!("{:?}", &ids[15][..4])));
    // Round trip inside the manifest encoding, and invalid lengths refused.
    let encoded = rmp_serde::to_vec(&history).unwrap();
    assert!(rmp_serde::from_slice::<WriteKeys>(&encoded).unwrap() == history);
    let invalid = rmp_serde::to_vec(&serde_bytes_of(&[0; 33])).unwrap();
    assert!(rmp_serde::from_slice::<WriteKeys>(&invalid).is_err());
    let too_many = rmp_serde::to_vec(&serde_bytes_of(&[0; 32 * (MAX_WRITE_KEYS + 1)])).unwrap();
    assert!(rmp_serde::from_slice::<WriteKeys>(&too_many).is_err());
    // An unknown key changes nothing; a confirmed older key keeps it and
    // the newer ones; the session's own key needs none.
    let current = [99; 32];
    history.confirm("0000000000000000", &current);
    assert_eq!(history.keys().len(), MAX_WRITE_KEYS);
    history.confirm(&crate::vault::write_key_id(&ids[13]), &current);
    let kept: Vec<_> = history.keys().iter().map(|key| **key).collect();
    assert_eq!(kept, [ids[15], ids[14], ids[13]]);
    history.confirm(&crate::vault::write_key_id(&current), &current);
    assert!(history.keys().is_empty());
}

/// Raw MessagePack bytes, as the manifest stores a history.
fn serde_bytes_of(bytes: &[u8]) -> impl serde::Serialize + '_ {
    struct Raw<'a>(&'a [u8]);
    impl serde::Serialize for Raw<'_> {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }
    Raw(bytes)
}

/// A commit accounts only for the items it changes: the manifest keeps the
/// vault's totals (sizes, attachment bytes), so an edit in a large vault
/// never visits the others, and reopening checks the totals it kept.
#[test]
fn a_commit_visits_only_the_items_it_changes() {
    use crate::vault::attachments::ATTACHMENT_SCANS;
    let (directory, mut vault, mut credentials) = stored(300);
    let scans = || ATTACHMENT_SCANS.get();
    let before = scans();
    rename(&mut vault, &mut credentials, 7, "Edited");
    assert!(scans() - before <= 2, "{} items visited", scans() - before);
    let attached = vault.total_attachment_bytes() as u64;
    assert_eq!(manifest(directory.path()).attachment_bytes, attached);
    let before = scans();
    vault
        .add_attachment(
            &Target::Id(3),
            "kept.bin",
            Zeroizing::new(vec![5; 4096]),
            &mut credentials,
        )
        .unwrap();
    assert_eq!(manifest(directory.path()).attachment_bytes, attached + 4096);
    // Adding an attachment checks the vault's own total (`attachments.rs`);
    // the commit adds the two versions of item 3.
    assert!(scans() - before <= 300 + 2, "{}", scans() - before);
    let before = scans();
    rename(&mut vault, &mut credentials, 3, "Still attached");
    assert!(scans() - before <= 2, "{} items visited", scans() - before);
    assert!(vault.delete_entry(Target::Id(3), &mut credentials).unwrap());
    assert_eq!(
        manifest(directory.path()).attachment_bytes,
        vault.total_attachment_bytes() as u64
    );
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}

/// The synced marker names a state only on this session's own line of
/// commits (the current state or one it later committed on top of, as when
/// an edit lands during an upload), costs one manifest write that leaves the
/// state and history alone, and survives compaction and reopening. Another
/// session, or a history it never committed, cannot set it; a history that
/// it names already stays confirmed in every session.
#[test]
fn the_synced_marker_names_only_this_sessions_line_of_commits() {
    let (directory, mut vault, mut credentials) = stored(5);
    let first = vault.sync_history().unwrap();
    assert_eq!(manifest(directory.path()).synced, [0; 32]);
    rename(&mut vault, &mut credentials, 3, "Three");
    let unmarked = vault.sync_history().unwrap();
    rename(&mut vault, &mut credentials, 4, "Four");
    let current = manifest(directory.path());
    assert!(vault.mark_synced(first).unwrap());
    let marked = manifest(directory.path());
    assert_eq!(marked.synced, first);
    assert_eq!(
        (marked.history, marked.sequence, marked.revision),
        (current.history, current.sequence, current.revision)
    );
    assert!(!vault.mark_synced([9; 32]).unwrap());
    vault.compact_storage(&mut credentials).unwrap();
    assert_eq!(manifest(directory.path()).synced, first);
    assert_eq!(manifest(directory.path()).history, current.history);
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(reopened.data, vault.data);
    assert!(!reopened.mark_synced(unmarked).unwrap(), "not its own line");
    assert_eq!(manifest(directory.path()).synced, first);
    assert!(reopened.mark_synced(first).unwrap(), "marked already");
    assert!(reopened.mark_synced(current.history).unwrap());
    assert!(
        vault.mark_synced(current.history).is_err(),
        "a stale session"
    );
}

/// The step a cloud apply recorded ([`Received`]) belongs to its synced
/// marker: local edits, compaction and reopening keep it, while a merge or
/// a marker for another state clears it.
#[test]
fn the_received_step_lives_exactly_as_long_as_its_synced_marker() {
    let step = Received {
        after: [1; 32],
        version: [2; 32],
    };
    for merge in [false, true] {
        let (directory, mut vault, mut credentials) = stored(5);
        let replace = |vault: &mut Vault, credentials: &mut VaultCredentials, applied| {
            let mut data = vault.data.clone();
            data.revision += 1;
            let plain = encode_document(&data, None).unwrap().to_vec();
            let bytes = try_encrypt_file_in_place(credentials, plain).unwrap();
            vault
                .store
                .replace(&vault.data, &data, &bytes, applied, credentials)
                .unwrap();
            vault.data = data;
        };
        replace(&mut vault, &mut credentials, Some(Some(step)));
        let applied = manifest(directory.path());
        assert_eq!(
            (applied.received, applied.synced),
            (Some(step), applied.history)
        );
        rename(&mut vault, &mut credentials, 3, "Three");
        vault.compact_storage(&mut credentials).unwrap();
        let edited = manifest(directory.path());
        assert_eq!(
            (edited.received, edited.synced),
            (Some(step), applied.synced)
        );
        let reopened = reopen(directory.path()).unwrap();
        assert_eq!(reopened.store.received(), Some(step));
        if merge {
            replace(&mut vault, &mut credentials, None);
        } else {
            assert!(vault.mark_synced(edited.history).unwrap());
        }
        assert_eq!(manifest(directory.path()).received, None);
    }
}

/// A strength score is derived data: scoring and keeping it changes no item
/// size, portable length or manifest, so the exact size accounting holds
/// and the next commit sees the same `before` as without it.
#[test]
fn a_kept_strength_score_changes_no_size_or_manifest() {
    let (directory, mut vault, mut credentials) = stored(5);
    let lengths = |vault: &Vault| -> Vec<u64> {
        vault
            .data
            .items
            .iter()
            .map(|(id, item)| item_len(*id, item).unwrap())
            .collect()
    };
    let (before, portable_before, manifest_before) = (
        lengths(&vault),
        portable(&vault),
        manifest(directory.path()),
    );
    let hint = encoded_size_hint(&vault.data);
    let audit = vault.audit_snapshot(&AuditOptions::default());
    assert_eq!(audit.findings(None, None).total, 4, "the active items");
    assert!(
        vault
            .active_items()
            .all(|item| item.strength.0.get().is_some())
    );
    assert_eq!(lengths(&vault), before);
    assert_eq!(portable(&vault), portable_before);
    assert_eq!(encoded_size_hint(&vault.data), hint);
    assert_eq!(manifest(directory.path()), manifest_before);
    rename(&mut vault, &mut credentials, 3, "After the audit");
    let after = manifest(directory.path());
    assert_eq!(after.portable_len(), portable(&vault));
    assert_eq!(after.item_bytes, lengths(&vault).iter().sum::<u64>());
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}
