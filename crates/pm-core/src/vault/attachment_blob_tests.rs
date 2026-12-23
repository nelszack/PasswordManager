//! Attachments as encrypted blobs in transaction storage: on-demand
//! loading, reference integrity, garbage collection, the cost of an edit,
//! rotation, and the portable formats that still carry content inline.
use super::*;
use crate::vault::persistence::{
    BLOB_OVERHEAD, bytes_written, fail_next_sync_of, take_durability_events, take_reference_scans,
    with_lock_attempts, with_storage_fault,
};
use crate::vault::test::{key, persist_fixture};

const MIB: usize = 1024 * 1024;

fn holder(names: &[&str]) -> Vault {
    Vault::from_entries(
        names
            .iter()
            .enumerate()
            .map(|(index, name)| VaultEntry {
                id: index + 1,
                name: (*name).into(),
                password: format!("synthetic-secret-{index}").into(),
                ..Default::default()
            })
            .collect(),
        None,
    )
}
fn stored(names: &[&str]) -> (tempfile::TempDir, Vault, VaultCredentials) {
    persist_fixture(holder(names), "vault.enc")
}
fn content(seed: u8, len: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31) ^ seed)
            .collect(),
    )
}
fn attach(
    vault: &mut Vault,
    credentials: &mut VaultCredentials,
    id: usize,
    name: &str,
    data: &[u8],
) {
    vault
        .add_attachment(
            &Target::Id(id),
            name,
            Zeroizing::new(data.to_vec()),
            credentials,
        )
        .unwrap();
}
fn blob_dir(directory: &Path) -> std::path::PathBuf {
    directory.join("vault.enc.storage").join("blobs")
}
/// Blob file names and sizes, ignoring nothing: temporary files count.
fn blob_files(directory: &Path) -> Vec<(String, u64)> {
    let mut files: Vec<_> = fs::read_dir(blob_dir(directory))
        .map(|entries| {
            entries
                .map(|e| e.unwrap())
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        e.metadata().unwrap().len(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}
fn reopen(directory: &Path) -> Result<Vault, VaultError> {
    let mut credentials = key(42);
    persistence::lookup_vault_in(directory, &mut credentials, Some("vault.enc"))
        .map(|found| found.expect("selected vault").1)
}
fn change_password(
    vault: &mut Vault,
    credentials: &mut VaultCredentials,
    id: usize,
    password: &str,
) {
    assert!(
        vault
            .update_entry_with_limit(
                crate::types::EntryUpdate {
                    target: Target::Id(id),
                    update: crate::types::EntryChanges::default(),
                    password: Some(password.into()),
                },
                credentials,
                10,
            )
            .unwrap()
    );
}
/// Attachment plaintext the unlocked vault holds in memory.
fn resident(vault: &Vault) -> u64 {
    vault
        .data
        .items
        .values()
        .flat_map(|item| &item.attachments)
        .map(|attachment| match &attachment.content {
            attachments::Content::Inline(bytes) => bytes.len() as u64,
            attachments::Content::Stored(_, blobs) => blobs.pending_bytes() as u64,
        })
        .sum()
}

#[test]
fn attachments_are_sealed_blobs_read_on_demand_and_never_resident() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let data = content(1, MIB + 3);
    attach(&mut vault, &mut credentials, 1, "scan.pdf", &data);
    let files = blob_files(directory.path());
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].1, BLOB_OVERHEAD + data.len() as u64);
    let raw = fs::read(blob_dir(directory.path()).join(&files[0].0)).unwrap();
    assert!(
        !raw.windows(64).any(|w| w == &data[4096..4160]),
        "blob files hold no plaintext"
    );
    // The committed session and a fresh unlock hold references only.
    assert_eq!(resident(&vault), 0);
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(resident(&reopened), 0);
    assert_eq!(reopened.data, vault.data);
    assert_eq!(
        *reopened
            .attachment_data(&Target::Id(1), "SCAN.pdf")
            .unwrap(),
        *data
    );
    // Reading leaves nothing behind either: no cache keeps the plaintext.
    assert_eq!(resident(&reopened), 0);
    let detail = reopened.management_item(1, false).unwrap();
    assert_eq!(detail.attachments[0].size, data.len() as u64);
    // Locking wipes the blob keys every stored attachment holds.
    let mut locked = reopened;
    let content = locked.item(1).unwrap().attachments[0].content.clone();
    locked.zeroize();
    assert_eq!(content.read().unwrap_err(), VaultError::Locked);
}

#[test]
fn a_password_edit_next_to_a_five_mib_attachment_writes_only_small_frames() {
    let (directory, mut vault, mut credentials) = stored(&["Holder", "Other"]);
    attach(
        &mut vault,
        &mut credentials,
        1,
        "large.bin",
        &content(2, attachments::MAX_ATTACHMENT_BYTES),
    );
    let blobs = blob_files(directory.path());
    let mut most = 0;
    for round in 0..40 {
        let before = bytes_written();
        change_password(&mut vault, &mut credentials, 1, &format!("edited-{round}"));
        most = most.max(bytes_written() - before);
    }
    // Compaction rewrites the checkpoint, which holds references only.
    let before = bytes_written();
    vault.compact_storage(&mut credentials).unwrap();
    let compaction = bytes_written() - before;
    // A commit rewrites the manifest, whose frame tail holds up to 16 KiB
    // before it spills to the log in one append: never the 5 MiB blob.
    assert!(most < 40 * 1024, "an edit wrote {most} bytes");
    assert!(
        compaction < 16 * 1024,
        "compaction wrote {compaction} bytes"
    );
    assert_eq!(blob_files(directory.path()), blobs, "the blob is untouched");
    eprintln!("bytes written per password edit: at most {most}; compaction: {compaction}");
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(reopened.data, vault.data);
    assert_eq!(
        reopened
            .attachment_data(&Target::Id(1), "large.bin")
            .unwrap()
            .len(),
        attachments::MAX_ATTACHMENT_BYTES
    );
}

#[test]
fn tampered_missing_swapped_truncated_and_foreign_blobs_fail_clearly() {
    let (directory, mut vault, mut credentials) = stored(&["Holder", "Other"]);
    attach(&mut vault, &mut credentials, 1, "a.bin", &content(3, 4096));
    attach(&mut vault, &mut credentials, 2, "b.bin", &content(4, 4096));
    let (other, mut other_vault, mut other_credentials) = stored(&["Foreign"]);
    attach(
        &mut other_vault,
        &mut other_credentials,
        1,
        "a.bin",
        &content(3, 4096),
    );
    let blobs = blob_dir(directory.path());
    let id = |vault: &Vault, item: usize| {
        hex::encode(
            vault.item(item).unwrap().attachments[0]
                .content
                .reference()
                .unwrap()
                .id,
        )
    };
    let (a, b) = (blobs.join(id(&vault, 1)), blobs.join(id(&vault, 2)));
    let foreign = blob_dir(other.path()).join(id(&other_vault, 1));
    assert_ne!(
        id(&vault, 1),
        id(&other_vault, 1),
        "equal content gets unrelated IDs in another vault"
    );
    let original = fs::read(&a).unwrap();
    let flip = |at: usize| {
        let mut bytes = original.clone();
        bytes[at] ^= 1;
        bytes
    };
    let cases: Vec<(&str, Option<Vec<u8>>, &str)> = vec![
        ("magic", Some(flip(0)), "damaged"),
        ("nonce", Some(flip(10)), "failed authentication"),
        ("ciphertext", Some(flip(100)), "failed authentication"),
        (
            "tag",
            Some(flip(original.len() - 1)),
            "failed authentication",
        ),
        (
            "swapped",
            Some(fs::read(&b).unwrap()),
            "failed authentication",
        ),
        (
            "foreign",
            Some(fs::read(&foreign).unwrap()),
            "failed authentication",
        ),
        (
            "truncated",
            Some(original[..original.len() - 1].to_vec()),
            "damaged",
        ),
        ("missing", None, "missing"),
    ];
    for (case, bytes, expected) in cases {
        match bytes {
            Some(bytes) => fs::write(&a, bytes).unwrap(),
            None => fs::remove_file(&a).unwrap(),
        }
        // Unlocking does not read blobs: the vault still opens.
        let reopened = reopen(directory.path()).unwrap();
        for opened in [&vault, &reopened] {
            let error = opened
                .attachment_data(&Target::Id(1), "a.bin")
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{case}: {error}");
            assert!(
                opened.sync_snapshot().is_err(),
                "{case}: no snapshot omits content"
            );
            assert!(opened.attachment_data(&Target::Id(2), "b.bin").is_ok());
        }
        fs::write(&a, &original).unwrap();
        assert!(vault.attachment_data(&Target::Id(1), "a.bin").is_ok());
    }
    // A missing blob blocks neither edits nor removing the broken attachment,
    // and re-adding the same content repairs it.
    fs::remove_file(&a).unwrap();
    change_password(&mut vault, &mut credentials, 1, "still-editable");
    vault
        .remove_attachment(&Target::Id(1), "a.bin", &mut credentials)
        .unwrap();
    attach(&mut vault, &mut credentials, 1, "a.bin", &content(3, 4096));
    assert_eq!(fs::read(&a).unwrap().len(), original.len());
    assert!(
        reopen(directory.path())
            .unwrap()
            .attachment_data(&Target::Id(1), "a.bin")
            .is_ok()
    );
    // A damaged copy of re-added content is replaced, not trusted.
    fs::write(&a, flip(100)).unwrap();
    vault
        .remove_attachment(&Target::Id(1), "a.bin", &mut credentials)
        .unwrap();
    fs::write(&a, flip(100)).unwrap(); // left behind as if a sweep was interrupted
    attach(&mut vault, &mut credentials, 1, "a.bin", &content(3, 4096));
    assert!(vault.attachment_data(&Target::Id(1), "a.bin").is_ok());
}

#[test]
fn blobs_are_shared_by_equal_content_and_collected_once_unreferenced() {
    let (directory, mut vault, mut credentials) = stored(&["One", "Two", "Three"]);
    let shared = content(5, 2048);
    attach(&mut vault, &mut credentials, 1, "same.bin", &shared);
    attach(&mut vault, &mut credentials, 2, "copy.bin", &shared);
    attach(
        &mut vault,
        &mut credentials,
        3,
        "own.bin",
        &content(6, 2048),
    );
    assert_eq!(
        blob_files(directory.path()).len(),
        2,
        "equal content dedups"
    );
    vault
        .remove_attachment(&Target::Id(1), "same.bin", &mut credentials)
        .unwrap();
    assert_eq!(
        blob_files(directory.path()).len(),
        2,
        "still referenced by item 2"
    );
    // Trash keeps an item restorable, with its attachments.
    assert!(vault.delete_entry(Target::Id(2), &mut credentials).unwrap());
    assert_eq!(blob_files(directory.path()).len(), 2);
    vault.restore_trashed(2, &mut credentials).unwrap();
    assert_eq!(
        *vault.attachment_data(&Target::Id(2), "copy.bin").unwrap(),
        *shared
    );
    assert!(vault.delete_entry(Target::Id(2), &mut credentials).unwrap());
    vault.purge_trash(Some(2), &mut credentials).unwrap();
    assert_eq!(
        blob_files(directory.path()).len(),
        1,
        "purged content is removed"
    );
    // Leftovers of an interrupted publish are collected by the next sweep.
    fs::write(blob_dir(directory.path()).join(".tmpLEFT"), b"partial").unwrap();
    fs::write(blob_dir(directory.path()).join("ab".repeat(32)), b"orphan").unwrap();
    fs::write(blob_dir(directory.path()).join("unrelated.txt"), b"kept").unwrap();
    vault.compact_storage(&mut credentials).unwrap();
    let names: Vec<_> = blob_files(directory.path())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&"unrelated.txt".to_owned()));
    assert!(
        reopen(directory.path())
            .unwrap()
            .attachment_data(&Target::Id(3), "own.bin")
            .is_ok()
    );
}

/// The checkpoint's name, which changes with every compaction.
fn checkpoint(directory: &Path) -> String {
    fs::read_dir(directory.join("vault.enc.storage"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .find(|name| name.ends_with(".checkpoint"))
        .unwrap()
}

/// What a commit may release is decided from the items it changed: edits
/// next to attachments, or to items without any, never scan the vault, even
/// across a compaction. Only a released reference does, and a blob another
/// item still references survives it.
#[test]
fn only_a_commit_that_releases_a_reference_scans_for_garbage() {
    let (directory, mut vault, mut credentials) = stored(&["One", "Two", "Three"]);
    let shared = content(12, 3000);
    attach(&mut vault, &mut credentials, 1, "a.bin", &shared);
    attach(&mut vault, &mut credentials, 2, "b.bin", &shared);
    assert_eq!(blob_files(directory.path()).len(), 1, "one shared blob");
    // An explicit compaction sweeps once; the session then knows blobs/ clean.
    vault.compact_storage(&mut credentials).unwrap();
    take_reference_scans();

    let generation = checkpoint(directory.path());
    for round in 0..300 {
        change_password(
            &mut vault,
            &mut credentials,
            1 + round % 3,
            &format!("synthetic-{round}"),
        );
    }
    assert_ne!(checkpoint(directory.path()), generation, "a compaction ran");
    assert_eq!(take_reference_scans(), 0, "no commit scanned the vault");

    // Trashing keeps the attachment: nothing is released.
    assert!(vault.delete_entry(Target::Id(1), &mut credentials).unwrap());
    assert_eq!(take_reference_scans(), 0);
    // Purging item 1 releases its reference; item 2 still holds the blob.
    vault.purge_trash(Some(1), &mut credentials).unwrap();
    assert_eq!(take_reference_scans(), 1);
    assert_eq!(blob_files(directory.path()).len(), 1, "item 2 keeps it");
    assert_eq!(
        *reopen(directory.path())
            .unwrap()
            .attachment_data(&Target::Id(2), "b.bin")
            .unwrap(),
        *shared
    );
    // The last reference goes: the blob goes with it.
    vault
        .remove_attachment(&Target::Id(2), "b.bin", &mut credentials)
        .unwrap();
    assert_eq!(take_reference_scans(), 1);
    assert!(blob_files(directory.path()).is_empty());
}

/// Compaction runs only every 1,024 frames, but a replaced attachment's blob
/// does not wait for one: replay reads no blob, so the commit that releases
/// the last reference deletes it, and `blobs/` holds one blob throughout.
#[test]
fn replaced_attachments_are_collected_without_waiting_for_a_compaction() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let generation = checkpoint(directory.path());
    for round in 0..40u8 {
        if round > 0 {
            vault
                .remove_attachment(&Target::Id(1), "scan.bin", &mut credentials)
                .unwrap();
        }
        attach(
            &mut vault,
            &mut credentials,
            1,
            "scan.bin",
            &content(round, MIB),
        );
        let files = blob_files(directory.path());
        assert_eq!(files.len(), 1, "round {round}");
        assert_eq!(files[0].1, MIB as u64 + BLOB_OVERHEAD, "round {round}");
    }
    assert_eq!(
        checkpoint(directory.path()),
        generation,
        "no compaction ran"
    );
    // Replay passes 79 frames, 78 of them naming collected blobs.
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(
        *reopened
            .attachment_data(&Target::Id(1), "scan.bin")
            .unwrap(),
        *content(39, MIB)
    );
}

/// A failed commit can leave a published blob nothing references. The
/// session remembers it, so the next compaction collects it even though
/// that commit released nothing itself.
#[test]
fn a_compaction_after_a_failed_commit_collects_its_leftovers() {
    let (directory, mut vault, mut credentials) = stored(&["One", "Two"]);
    attach(
        &mut vault,
        &mut credentials,
        2,
        "kept.bin",
        &content(13, 1000),
    );
    vault.compact_storage(&mut credentials).unwrap();
    fail_next_sync_of(&blob_dir(directory.path()));
    vault
        .add_attachment(
            &Target::Id(1),
            "lost.bin",
            content(14, 1000),
            &mut credentials,
        )
        .unwrap_err();
    assert_eq!(
        blob_files(directory.path()).len(),
        2,
        "an unreferenced blob"
    );
    take_reference_scans();
    let generation = checkpoint(directory.path());
    for round in 0..300 {
        change_password(
            &mut vault,
            &mut credentials,
            1,
            &format!("synthetic-{round}"),
        );
    }
    assert_ne!(checkpoint(directory.path()), generation, "a compaction ran");
    assert_eq!(take_reference_scans(), 1, "only that compaction scanned");
    assert_eq!(blob_files(directory.path()).len(), 1);
    assert!(
        reopen(directory.path())
            .unwrap()
            .attachment_data(&Target::Id(2), "kept.bin")
            .is_ok()
    );
}

#[test]
fn a_failed_commit_never_leaves_a_referenced_blob_missing() {
    for operation in ["add", "remove"] {
        let mut at = 0;
        loop {
            let (directory, mut vault, mut credentials) = stored(&["One", "Two"]);
            attach(
                &mut vault,
                &mut credentials,
                1,
                "kept.bin",
                &content(7, 1000),
            );
            let (result, reached) = with_storage_fault(Some(at), || match operation {
                "add" => vault.add_attachment(
                    &Target::Id(2),
                    "new.bin",
                    content(8, 1000),
                    &mut credentials,
                ),
                _ => vault.remove_attachment(&Target::Id(1), "kept.bin", &mut credentials),
            });
            let disk = reopen(directory.path()).unwrap();
            assert_eq!(disk.data, vault.data, "{operation} fault {at}: {result:?}");
            for item in disk.data.items.values() {
                for attachment in &item.attachments {
                    attachment.content.read().unwrap();
                }
            }
            // The session keeps working and the next commit cleans up.
            vault
                .remove_attachment(&Target::Id(1), "kept.bin", &mut credentials)
                .ok();
            vault.compact_storage(&mut credentials).unwrap();
            assert_eq!(
                blob_files(directory.path()).len(),
                vault.referenced_blobs().len(),
                "{operation} fault {at}: orphans remain"
            );
            if result.is_ok() && at >= reached {
                break;
            }
            at += 1;
        }
    }
}

#[test]
fn rotation_reencrypts_every_blob_under_new_ids_and_removes_the_old_ones() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    vault.rekey(&mut credentials, password.clone()).unwrap();
    let data = content(9, 3000);
    attach(&mut vault, &mut credentials, 1, "doc.bin", &data);
    let before = blob_files(directory.path());
    let revision = vault.item(1).unwrap().revision;
    let generation = |credentials: &VaultCredentials| {
        crate::encryption::key_block(credentials)
            .unwrap()
            .generation()
    };
    let old_generation = generation(&credentials);
    vault.rotate_data_key(&mut credentials, &password).unwrap();
    assert_eq!(
        generation(&credentials),
        old_generation + 1,
        "a rotation is the next credential generation"
    );
    let after = blob_files(directory.path());
    assert_eq!(after.len(), 1);
    assert_ne!(after[0].0, before[0].0, "the ID is keyed by the data key");
    assert_eq!(vault.item(1).unwrap().revision, revision);
    assert_eq!(
        *vault.attachment_data(&Target::Id(1), "doc.bin").unwrap(),
        *data
    );
    let mut unlock: VaultCredentials = password.into();
    let (_, reopened) =
        persistence::lookup_vault_in(directory.path(), &mut unlock, Some("vault.enc"))
            .unwrap()
            .unwrap();
    assert_eq!(reopened.data, vault.data);
    assert_eq!(
        *reopened.attachment_data(&Target::Id(1), "doc.bin").unwrap(),
        *data
    );
}

/// A publish that renamed a blob into place but failed to sync `blobs/`
/// leaves a valid file a power loss can still drop. A retry reuses that file,
/// so it must sync the directory entries before committing a reference to
/// it; so must an import that finds a valid copy.
#[test]
fn a_retry_that_reuses_an_unsynced_blob_makes_it_durable_before_committing() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let blobs = blob_dir(directory.path());
    let storage = directory.path().join("vault.enc.storage");
    let manifest = directory.path().join("vault.enc");
    let data = content(11, 4000);
    fail_next_sync_of(&blobs);
    let error = vault
        .add_attachment(&Target::Id(1), "scan.pdf", data.clone(), &mut credentials)
        .unwrap_err();
    assert!(!error.committed(), "{error}");
    assert!(vault.item(1).unwrap().attachments.is_empty());
    assert_eq!(blob_files(directory.path()).len(), 1, "renamed, not synced");

    take_durability_events();
    attach(&mut vault, &mut credentials, 1, "scan.pdf", &data);
    let events = take_durability_events();
    let commit = events
        .iter()
        .position(|path| *path == manifest)
        .expect("the retry commits");
    for directory in [&blobs, &storage] {
        assert!(
            events[..commit].contains(directory),
            "{directory:?} synced before the commit: {events:?}"
        );
    }

    // The sync protocol's import: same guarantee when a copy is reused.
    let reference = *vault.referenced_blobs().first().unwrap();
    let sealed = vault.export_blob(&reference).unwrap();
    vault
        .remove_attachment(&Target::Id(1), "scan.pdf", &mut credentials)
        .unwrap();
    assert!(blob_files(directory.path()).is_empty());
    fail_next_sync_of(&blobs);
    vault.import_blob(&reference, &sealed).unwrap_err();
    take_durability_events();
    vault.import_blob(&reference, &sealed).unwrap();
    let events = take_durability_events();
    assert!(
        events.contains(&blobs) && events.contains(&storage),
        "{events:?}"
    );
}

/// A rotation that failed after adopting attachments under its new key must
/// not leave that key's blob handle behind: a later rotation without
/// attachments would otherwise make it the session's, and attachments added
/// afterwards would be stored under a key no reopened session derives.
#[test]
fn a_failed_rotation_leaves_no_blob_handle_for_later_attachments() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    vault.rekey(&mut credentials, password.clone()).unwrap();
    attach(
        &mut vault,
        &mut credentials,
        1,
        "old.bin",
        &content(1, 2000),
    );
    let (result, _) = with_storage_fault(Some(0), || {
        vault.rotate_data_key(&mut credentials, &password)
    });
    let error = result.unwrap_err();
    assert!(!error.committed(), "{error}");
    vault
        .remove_attachment(&Target::Id(1), "old.bin", &mut credentials)
        .unwrap();
    vault.rotate_data_key(&mut credentials, &password).unwrap();
    let data = content(2, 3000);
    attach(&mut vault, &mut credentials, 1, "new.bin", &data);
    drop(vault);
    drop(credentials);

    let mut unlock: VaultCredentials = password.into();
    let (_, reopened) =
        persistence::lookup_vault_in(directory.path(), &mut unlock, Some("vault.enc"))
            .unwrap()
            .unwrap();
    assert_eq!(
        *reopened.attachment_data(&Target::Id(1), "new.bin").unwrap(),
        *data
    );
}

/// Rotation decrypts each attachment to re-encrypt it under the new key. If
/// a later one cannot be read, the content already staged is dropped with
/// the failed attempt instead of staying in the session.
#[test]
fn a_rotation_that_cannot_read_an_attachment_keeps_no_plaintext() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    vault.rekey(&mut credentials, password.clone()).unwrap();
    let readable = content(3, 5000);
    attach(&mut vault, &mut credentials, 1, "readable.bin", &readable);
    attach(
        &mut vault,
        &mut credentials,
        1,
        "lost.bin",
        &content(4, 6000),
    );
    let lost = vault.item(1).unwrap().attachments[1]
        .content
        .reference()
        .unwrap();
    fs::remove_file(blob_dir(directory.path()).join(hex::encode(lost.id))).unwrap();

    let error = vault
        .rotate_data_key(&mut credentials, &password)
        .unwrap_err();
    assert!(error.to_string().contains("missing"), "{error}");
    assert_eq!(vault.store.staged_bytes(), 0, "no staged plaintext remains");
    assert!(!vault.store.holds_next_blobs(), "nor the new key's subkeys");
    assert_eq!(
        *vault
            .attachment_data(&Target::Id(1), "readable.bin")
            .unwrap(),
        *readable
    );
}

#[test]
fn backups_exports_and_snapshots_carry_content_and_restore_as_blobs() {
    crate::file::init_test_data_dir();
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    let data = content(10, 70_000);
    attach(&mut vault, &mut credentials, 1, "keep.pdf", &data);
    // Encrypted backup: self-contained, restored as a new layout of blobs.
    let backup = vault
        .backup_bytes(&mut credentials.clone(), MAX_BACKUP_BYTES)
        .unwrap();
    let restored_dir = tempfile::tempdir().unwrap();
    let mut restore_key = credentials.clone();
    let filename = backup::decode_backup(&backup, &mut restore_key, restored_dir.path()).unwrap();
    let (_, restored) =
        persistence::lookup_vault_in(restored_dir.path(), &mut restore_key, Some(&filename))
            .unwrap()
            .unwrap();
    assert_eq!(resident(&restored), 0);
    assert_eq!(
        *restored
            .attachment_data(&Target::Id(1), "keep.pdf")
            .unwrap(),
        *data
    );
    // Portable JSON: imported into an existing stored vault.
    let json = directory.path().join("export.json").display().to_string();
    vault.export(json.clone(), false).unwrap();
    let (target_dir, mut target, mut target_key) = stored(&["Existing"]);
    target
        .import_with_options(json, ConflictPolicy::Skip, false, None, 10, &mut target_key)
        .unwrap();
    let id = target
        .entry_id(&Target::Name("Holder".into()))
        .unwrap()
        .unwrap();
    assert_eq!(
        *target.attachment_data(&Target::Id(id), "keep.pdf").unwrap(),
        *data
    );
    assert_eq!(resident(&target), 0);
    assert_eq!(blob_files(target_dir.path()).len(), 1);
    // The sync snapshot is a portable file with the content inline; a
    // portable snapshot at a vault name converts to blobs.
    let snapshot = vault.sync_snapshot().unwrap();
    let plain = decrypt_file(&mut credentials.clone(), &snapshot).unwrap();
    let decoded = persistence::decode_document(&plain).unwrap();
    assert_eq!(decoded, vault.data, "inline content equals its blob");
    let converted_dir = tempfile::tempdir().unwrap();
    fs::write(converted_dir.path().join("vault.enc"), &snapshot).unwrap();
    let converted = reopen(converted_dir.path()).unwrap();
    assert_eq!(converted.data, vault.data);
    assert_eq!(resident(&converted), 0);
    assert_eq!(blob_files(converted_dir.path()).len(), 1);
}

#[test]
fn applying_an_unchanged_cloud_copy_rewrites_no_blob() {
    let (directory, mut vault, mut credentials) = stored(&["Holder", "Other"]);
    attach(
        &mut vault,
        &mut credentials,
        1,
        "big.bin",
        &content(11, 2 * MIB),
    );
    let blobs = blob_files(directory.path());
    let mut remote = vault.data.clone();
    remote.revision += 1;
    remote.items.get_mut(&ItemId(2)).unwrap().entry.name = "Cloud".into();
    let bytes = try_encrypt_file_in_place(
        &mut key(42),
        persistence::encode_document(&remote, None)
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let before = bytes_written();
    vault.apply_cloud(&mut credentials, &bytes).unwrap();
    let written = bytes_written() - before;
    assert_eq!(blob_files(directory.path()), blobs);
    // The applied snapshot is cached (it is the portable file) but no blob is rewritten.
    assert!(written < bytes.len() as u64 + 64 * 1024, "{written} bytes");
    assert_eq!(resident(&vault), 0);
    assert_eq!(reopen(directory.path()).unwrap().data, vault.data);
}

#[test]
fn sealed_blobs_move_between_devices_of_a_vault_unchanged() {
    let (directory, mut vault, mut credentials) = stored(&["Holder"]);
    attach(
        &mut vault,
        &mut credentials,
        1,
        "moved.bin",
        &content(12, 5000),
    );
    let reference = *vault.referenced_blobs().iter().next().unwrap();
    let sealed = vault.export_blob(&reference).unwrap();
    // Another device: the same vault (data key and ID) in its own directory.
    let device = tempfile::tempdir().unwrap();
    fs::write(
        device.path().join("vault.enc"),
        vault.sync_snapshot().unwrap(),
    )
    .unwrap();
    let other = reopen(device.path()).unwrap();
    fs::remove_dir_all(blob_dir(device.path())).unwrap();
    let mut tampered = sealed.clone();
    tampered[60] ^= 1;
    assert!(other.import_blob(&reference, &tampered).is_err());
    assert!(other.attachment_data(&Target::Id(1), "moved.bin").is_err());
    other.import_blob(&reference, &sealed).unwrap();
    assert_eq!(
        fs::read(blob_dir(device.path()).join(hex::encode(reference.id))).unwrap(),
        sealed
    );
    assert_eq!(
        *other.attachment_data(&Target::Id(1), "moved.bin").unwrap(),
        *content(12, 5000)
    );
    drop(directory);
}

/// Bytes written by a password edit next to 5 × 5 MiB of attachments, and the
/// memory an unlock keeps (Linux only: `/proc/self`). Run alone:
/// `cargo test --release -p pm-core --lib attachment_cost_measurements -- --ignored --nocapture --exact`
#[test]
#[ignore = "measurement; see docs/storage-log.md"]
fn attachment_cost_measurements() {
    fn proc_value(file: &str, key: &str) -> u64 {
        let text = std::fs::read_to_string(format!("/proc/self/{file}")).unwrap();
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap()
            .parse()
            .unwrap()
    }
    let vault = Vault::from_entries(
        (1..=6)
            .map(|id| VaultEntry {
                id,
                name: format!("Holder {id}"),
                password: "synthetic-secret".into(),
                ..Default::default()
            })
            .collect(),
        None,
    );
    let (directory, mut vault, mut credentials) =
        crate::vault::test::persist_fixture(vault, "measure.enc");
    for id in 1..=5 {
        vault
            .add_attachment(
                &Target::Id(id),
                "large.bin",
                Zeroizing::new(
                    (0..5 * 1024 * 1024)
                        .map(|i| (i % 251) as u8 ^ id as u8)
                        .collect(),
                ),
                &mut credentials,
            )
            .unwrap();
    }
    let mut edits = Vec::new();
    for round in 0..20 {
        let before = proc_value("io", "wchar:");
        vault
            .update_entry_with_limit(
                crate::types::EntryUpdate {
                    target: Target::Id(1),
                    update: crate::types::EntryChanges::default(),
                    password: Some(format!("edited-{round}").into()),
                },
                &mut credentials,
                10,
            )
            .unwrap();
        edits.push(proc_value("io", "wchar:") - before);
    }
    drop(vault);
    let rss_before = proc_value("status", "VmRSS:");
    let mut key = crate::vault::test::key(42);
    let (_, reopened) =
        persistence::lookup_vault_in(directory.path(), &mut key, Some("measure.enc"))
            .unwrap()
            .unwrap();
    let rss_after = proc_value("status", "VmRSS:");
    let total: u64 = edits.iter().sum();
    eprintln!(
        "password edit bytes written: max {} mean {} (20 edits, {} total); unlock RSS growth {} KiB",
        edits.iter().max().unwrap(),
        total / edits.len() as u64,
        total,
        rss_after.saturating_sub(rss_before)
    );
    drop(reopened);
}

/// Passwords an audit scored, as `vault/audit.rs` counts them.
fn scored(vault: &Vault) -> usize {
    super::audit::SCORED.set(0);
    let _ = vault
        .audit_snapshot(&AuditOptions::default())
        .findings(None, None);
    super::audit::SCORED.take()
}
fn strength_path(directory: &Path) -> std::path::PathBuf {
    directory.join("vault.enc.storage").join("strength")
}
fn unlock(directory: &Path, password: &PasswordType) -> Vault {
    let mut credentials: VaultCredentials = password.clone().into();
    persistence::lookup_vault_in(directory, &mut credentials, Some("vault.enc"))
        .unwrap()
        .unwrap()
        .1
}

/// Kept strength scores (`strength`, derived data outside every commit) and
/// blobs live side by side in the storage directory. A blob sweep and a
/// compaction's collection leave the score file alone and never count it as
/// a blob; a credential change keeps both (same data key); a data-key
/// rotation drops the scores sealed under the old key and re-encrypts every
/// blob, losing none.
#[test]
fn blob_collection_keeps_strength_scores_and_a_rotation_drops_them_but_no_blob() {
    let (directory, mut vault, mut credentials) = stored(&["One", "Two", "Three"]);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    vault.rekey(&mut credentials, password.clone()).unwrap();
    let (first, second) = (content(21, 4000), content(22, 4000));
    attach(&mut vault, &mut credentials, 1, "a.bin", &first);
    attach(&mut vault, &mut credentials, 2, "b.bin", &second);
    assert_eq!(scored(&vault), 3);
    let scores = fs::read(strength_path(directory.path())).unwrap();

    // Releasing a reference sweeps blobs/; a compaction also collects
    // superseded generations and sweeps again.
    vault
        .remove_attachment(&Target::Id(1), "a.bin", &mut credentials)
        .unwrap();
    assert_eq!(blob_files(directory.path()).len(), 1);
    vault.compact_storage(&mut credentials).unwrap();
    assert_eq!(fs::read(strength_path(directory.path())).unwrap(), scores);
    let blobs = blob_files(directory.path());
    assert_eq!(blobs.len(), 1);
    assert!(blobs.iter().all(|(name, _)| name.len() == 64));
    let reopened = unlock(directory.path(), &password);
    assert_eq!(scored(&reopened), 0, "the scores are recalled");
    assert_eq!(
        *reopened.attachment_data(&Target::Id(2), "b.bin").unwrap(),
        *second
    );
    drop(reopened);

    // A credential change keeps the data key: scores and blobs stay.
    let changed = PasswordType::Password("Velvet-Orchard-Comet-5816?".into());
    vault.rekey(&mut credentials, changed.clone()).unwrap();
    assert_eq!(blob_files(directory.path()), blobs);
    let reopened = unlock(directory.path(), &changed);
    assert_eq!(scored(&reopened), 0, "still recalled");
    assert_eq!(
        *reopened.attachment_data(&Target::Id(2), "b.bin").unwrap(),
        *second
    );
    drop(reopened);

    // A rotation starts a new epoch: the old scores go, every blob is
    // re-encrypted under a new ID, and none is lost.
    vault.rotate_data_key(&mut credentials, &changed).unwrap();
    assert!(!strength_path(directory.path()).exists());
    let rotated = blob_files(directory.path());
    assert_eq!(rotated.len(), 1);
    assert_ne!(rotated[0].0, blobs[0].0);
    let reopened = unlock(directory.path(), &changed);
    assert_eq!(
        *reopened.attachment_data(&Target::Id(2), "b.bin").unwrap(),
        *second
    );
    assert_eq!(scored(&reopened), 3, "scored afresh under the new key");
    assert!(strength_path(directory.path()).exists());
}

/// The writer lock of a layout, held as a commit or a score write holds it.
fn hold_layout_lock(directory: &Path) -> fs::File {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(directory.join("vault.enc.storage").join("lock"))
        .unwrap();
    lock.try_lock().unwrap();
    lock
}

/// A blob commit and a score write share the writer lock, in both orders,
/// with no timing assumed. (1) Another session commits an attachment just
/// before an audit's score write takes the lock: the commit succeeds and
/// reads back, and the write lands after it. (2) A score write that finds
/// the lock held (as during a commit) skips the write: the previous score
/// file stays byte for byte, the next commit succeeds, and the skipped
/// score only costs a rescore after the next unlock.
#[test]
fn score_writes_and_blob_commits_take_the_writer_lock_in_either_order() {
    let (directory, writer, credentials) = stored(&["One", "Two"]);
    let auditor = reopen(directory.path()).unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    let data = content(31, 2000);
    let attached = data.clone();
    super::strength::BEFORE_WRITE.set(Some(Box::new(move || {
        let (mut writer, mut credentials) = (writer, credentials);
        attach(&mut writer, &mut credentials, 1, "first.bin", &attached);
        sent.send((writer, credentials)).unwrap();
    })));
    assert_eq!(scored(&auditor), 2);
    let (mut writer, mut credentials) = received.try_recv().expect("the commit ran first");
    let kept = fs::read(strength_path(directory.path())).expect("the write landed after it");
    drop(auditor);
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(
        *reopened
            .attachment_data(&Target::Id(1), "first.bin")
            .unwrap(),
        *data
    );
    assert_eq!(scored(&reopened), 0, "the kept scores are recalled");
    drop(reopened);

    change_password(&mut writer, &mut credentials, 1, "synthetic-replaced-1");
    let auditor = reopen(directory.path()).unwrap();
    let lock = hold_layout_lock(directory.path());
    assert_eq!(
        with_lock_attempts(0, || scored(&auditor)),
        1,
        "scored in memory"
    );
    assert_eq!(
        fs::read(strength_path(directory.path())).unwrap(),
        kept,
        "a skipped write leaves the previous file"
    );
    drop(lock);
    let second = content(32, 2000);
    attach(&mut writer, &mut credentials, 2, "second.bin", &second);
    drop(auditor);
    let reopened = reopen(directory.path()).unwrap();
    assert_eq!(scored(&reopened), 1, "only the skipped score is redone");
    assert_eq!(
        *reopened
            .attachment_data(&Target::Id(1), "first.bin")
            .unwrap(),
        *data
    );
    assert_eq!(
        *reopened
            .attachment_data(&Target::Id(2), "second.bin")
            .unwrap(),
        *second
    );
    assert_eq!(scored(&reopen(directory.path()).unwrap()), 0, "now kept");
}
