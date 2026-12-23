use super::*;
use crate::cloud::engine::SyncHost as _;
use crate::cloud::engine::{self, Bind};
use crate::vault::sync::engine_tests::{
    Host, Remote, before_next_session, encrypt, publish, requests, serve, tag,
};
use std::sync::{Arc, Mutex};

#[path = "sync_crash_tests.rs"]
mod crashes;

fn entries(count: usize) -> Vec<VaultEntry> {
    (1..=count)
        .map(|id| VaultEntry {
            id,
            name: format!("Item {id}"),
            username: Some(format!("user{id}@example.com")),
            password: format!("secret-{id}").into(),
            url: Some(format!("https://site{id}.example")),
            ..Default::default()
        })
        .collect()
}

fn rename(host: &Host, id: usize, name: &str) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    assert!(
        vault
            .update_entry_with_limit(
                crate::types::EntryUpdate {
                    target: Target::Id(id),
                    update: crate::types::EntryChanges {
                        name: Some(name.into()),
                        ..Default::default()
                    },
                    password: None,
                },
                credentials,
                0,
            )
            .unwrap()
    );
}

fn data(host: &Host) -> VaultData {
    host.vault.lock().unwrap().0.data.clone()
}

/// The portable snapshot of `host`'s committed state.
fn snapshot(host: &Host) -> Vec<u8> {
    host.vault.lock().unwrap().0.sync_snapshot().unwrap()
}

fn path(host: &Host) -> std::path::PathBuf {
    host.vault.lock().unwrap().0.sync_path().unwrap()
}

/// A second device: a portable copy of `host`'s vault and its checkpoint
/// (no sync base), opened in its own directory. As a download records it,
/// the checkpoint names the copy's version while `host` is synchronized;
/// otherwise it names `host`'s synchronized state, which the copy is not.
fn second_device(host: &Host, remote_url: &str) -> (tempfile::TempDir, Host) {
    let directory = tempfile::tempdir().unwrap();
    let bytes = snapshot(host);
    let mut checkpoint = crate::cloud::binding(&path(host)).unwrap().unwrap();
    if checkpoint.digest.as_deref() == Some(host.vault.lock().unwrap().0.sync_token().as_str()) {
        checkpoint.digest = Some(crate::cloud::version(&bytes));
    }
    std::fs::write(directory.path().join("device.enc"), bytes).unwrap();
    crate::cloud::save_binding(&directory.path().join("device.enc"), &checkpoint).unwrap();
    let mut credentials = host.vault.lock().unwrap().1.clone();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut credentials, Some("device.enc"))
            .unwrap()
            .unwrap();
    (
        directory,
        Host {
            url: remote_url.to_owned(),
            vault: Mutex::new((vault, credentials)),
        },
    )
}

/// Device A with `count` items, connected to a chain-capable server.
async fn connected(count: usize) -> (tempfile::TempDir, Host, Arc<Mutex<Remote>>) {
    let vault = Vault::from_entries(entries(count), None);
    let (directory, vault, credentials) = crate::vault::test::persist_fixture(vault, "a.enc");
    let remote = Arc::new(Mutex::new(Remote::default()));
    let host = Host {
        url: serve(remote.clone()),
        vault: Mutex::new((vault, credentials)),
    };
    engine::sync(&host, None, Bind::Enable).await.unwrap();
    assert_eq!(requests(&remote), ["PUT if-none-match *"]);
    (directory, host, remote)
}

fn transferred(remote: &Mutex<Remote>) -> (usize, usize) {
    let mut remote = remote.lock().unwrap();
    let bytes = (remote.up, remote.down);
    (remote.up, remote.down) = (0, 0);
    bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn one_item_changes_travel_as_small_deltas_in_both_directions() {
    let (_a_dir, a, remote) = connected(300).await;
    let snapshot = snapshot(&a).len();
    let (_b_dir, b) = second_device(&a, &a.url);
    transferred(&remote);

    rename(&a, 7, "Edited on A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    let (up, _) = transferred(&remote);
    // One renamed item is one padded delta: the smallest 1 KiB bucket.
    assert_eq!(
        up,
        crate::encryption::DELTA_PAD_FLOOR,
        "snapshot {snapshot}"
    );

    // B has no sync base yet: its untouched file is the chain's anchor.
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    let (_, down) = transferred(&remote);
    // The chain body: magic, one record prefix (kind, version, length), the record.
    assert_eq!(down, 4 + 41 + crate::encryption::DELTA_PAD_FLOOR);
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    requests(&remote);

    // Several local transactions become one delta; A follows from its base.
    rename(&b, 1, "First on B");
    rename(&b, 2, "Second on B");
    {
        let mut guard = b.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        assert!(vault.delete_entry(Target::Id(3), credentials).unwrap());
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(2))]);
    assert_eq!(data(&a), data(&b));
    assert_eq!(remote.lock().unwrap().deltas.len(), 2);

    // A reopened vault keeps working from its sealed base.
    let reopened = {
        let (vault, credentials) = &*a.vault.lock().unwrap();
        let mut credentials = credentials.clone();
        let (_, reopened) = persistence::lookup_vault_in(
            _a_dir.path(),
            &mut credentials,
            Some(&vault.metadata.filename),
        )
        .unwrap()
        .unwrap();
        reopened
    };
    assert_eq!(reopened.data, data(&a));
    a.vault.lock().unwrap().0 = reopened;
    rename(&a, 9, "After reopening");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
}

/// Transaction storage sends and receives deltas too; a delta spanning
/// several revisions replaces its committed state in one step.
/// Idle syncs, and deltas sent or applied, never build or hash the local
/// portable snapshot: the cache record names its version. A full upload
/// builds and hashes it once, and uploads under that version.
#[tokio::test(flavor = "multi_thread")]
async fn only_full_uploads_build_and_hash_the_local_snapshot() {
    let work = |host: &Host| crate::vault::persistence::snapshot_work::of(&path(host));
    let synced = |host: &Host| {
        crate::cloud::binding(&path(host))
            .unwrap()
            .unwrap()
            .version
            .unwrap()
    };
    let local = |host: &Host| crate::cloud::version(&std::fs::read(path(host)).unwrap());
    let (_a_dir, a, remote) = connected(300).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    // The creation is a full upload: acknowledged as the snapshot's version.
    let created = work(&a);
    assert_eq!(synced(&a), local(&a));
    for _ in 0..3 {
        assert_eq!(
            engine::sync(&a, None, Bind::Existing).await.unwrap(),
            "Vault is up to date"
        );
    }
    assert_eq!(requests(&remote).len(), 3);
    assert_eq!(work(&a), created, "an idle sync builds and hashes nothing");

    rename(&a, 7, "Edited on A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    assert_eq!(
        work(&a),
        created,
        "a delta upload builds and hashes nothing"
    );

    // B has no sync base: the chain is anchored at the snapshot its cache
    // record names, so even that first apply reads no snapshot.
    let copied = work(&b);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        work(&b),
        copied,
        "an anchored apply builds and hashes nothing"
    );
    rename(&a, 8, "Edited again on A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        work(&b),
        copied,
        "an apply from a sealed base builds nothing"
    );
    requests(&remote);

    // A credential change goes up as a full snapshot, built and hashed once.
    let before = work(&a);
    rekey(
        &a,
        &PasswordType::Password("Cedar-Lantern-Quartz-9274!".into()),
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(3))]);
    assert_eq!(work(&a), (before.0 + 1, before.1 + 1));
    assert_eq!(synced(&a), local(&a));
    assert_eq!(
        remote.lock().unwrap().bytes,
        std::fs::read(path(&a)).unwrap()
    );
    let uploaded = work(&a);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(work(&a), uploaded);
}

#[tokio::test(flavor = "multi_thread")]
async fn transaction_storage_vaults_exchange_deltas() {
    let (a_dir, a, remote) = connected(300).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    rename(&a, 5, "Edited on migrated A");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    for id in 10..13 {
        rename(&b, id, "Edited on B");
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(2))]);
    assert_eq!(data(&a), data(&b));
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, reopened) = persistence::lookup_vault_in(a_dir.path(), &mut credentials, Some("a.enc"))
        .unwrap()
        .unwrap();
    assert!(reopened.uses_transaction_storage());
    assert_eq!(reopened.data, data(&b));
    assert_eq!(
        engine::sync(&a, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
}

/// The size of `host`'s cached snapshot file (0 when absent).
fn cached_len(host: &Host) -> u64 {
    std::fs::metadata(path(host)).map_or(0, |metadata| metadata.len())
}

/// Checkpoint generations in a storage directory.
fn checkpoints(storage: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(storage)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".checkpoint"))
        .collect();
    names.sort();
    names
}

/// Syncs scale with what changed, not with the vault: an unchanged vault
/// and a delta upload never materialize the portable snapshot, and applied
/// deltas commit one transaction (no checkpoint rewrite) that may advance the
/// revision by several steps and replays after a restart. An apply that
/// fails changes nothing, so the retry applies the same records.
#[tokio::test(flavor = "multi_thread")]
async fn syncs_touch_only_what_changed_and_applied_deltas_are_one_transaction() {
    let (_a_dir, a, remote) = connected(50).await;
    let (b_dir, b) = second_device(&a, &a.url);
    for (id, name) in [(1, "One"), (2, "Two"), (3, "Three")] {
        rename(&a, id, name);
    }
    assert_eq!(cached_len(&a), 0, "edits invalidate the cached snapshot");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    assert_eq!(cached_len(&a), 0, "a delta upload needs no snapshot");
    assert_eq!(
        engine::sync(&a, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(cached_len(&a), 0, "nor does an unchanged vault");
    requests(&remote);

    let storage = b_dir.path().join("device.enc.storage");
    let before = (checkpoints(&storage), data(&b));
    // The commit fails before it replaces anything.
    let error = {
        let _fault = persistence::write_fault_guard(1);
        engine::sync_checked(&b, None, Bind::Existing)
            .await
            .unwrap_err()
    };
    assert!(
        error.message.contains("injected failure"),
        "{}",
        error.message
    );
    assert_eq!((checkpoints(&storage), data(&b)), before);
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    assert_eq!(data(&b), data(&a));
    assert_eq!(data(&b).revision, before.1.revision + 3);
    assert_eq!(checkpoints(&storage), before.0, "one appended transaction");
    assert_eq!(cached_len(&b), 0, "no snapshot was materialized");
    let mut credentials = b.vault.lock().unwrap().1.clone();
    let (_, reopened) =
        persistence::lookup_vault_in(b_dir.path(), &mut credentials, Some("device.enc"))
            .unwrap()
            .unwrap();
    assert_eq!(reopened.data, data(&a), "the frame replays");
    assert_eq!(
        engine::sync(&b, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(cached_len(&b), 0);
    // B continues the chain from its base.
    rename(&b, 4, "Four");
    requests(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
}

/// Copies a file or directory tree.
fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    if from.is_dir() {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        }
    } else {
        std::fs::copy(from, to).unwrap();
    }
}

/// Replaces device A's layout (manifest and storage, not its sync files)
/// with `saved` and opens it again, as after restoring a file backup.
fn restore(directory: &std::path::Path, saved: &std::path::Path, a: &Host) -> Host {
    for name in ["a.enc", "a.enc.storage"] {
        let live = directory.join(name);
        if live.is_dir() {
            std::fs::remove_dir_all(&live).unwrap();
        } else {
            std::fs::remove_file(&live).unwrap();
        }
        copy_tree(&saved.join(name), &live);
    }
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, vault) = persistence::lookup_vault_in(directory, &mut credentials, Some("a.enc"))
        .unwrap()
        .unwrap();
    Host {
        url: a.url.clone(),
        vault: Mutex::new((vault, credentials)),
    }
}

/// A new device that installs the cloud's anchor and applies its chain:
/// exactly what another device receives.
async fn fresh_device(host: &Host) -> (tempfile::TempDir, Host) {
    let id = hex::encode(host.vault.lock().unwrap().0.vault_id());
    let download = engine::download(host, &id, false).await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let filename = download.install(directory.path()).unwrap();
    let mut credentials = host.vault.lock().unwrap().1.clone();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut credentials, Some(&filename))
            .unwrap()
            .unwrap();
    let device = Host {
        url: host.url.clone(),
        vault: Mutex::new((vault, credentials)),
    };
    engine::sync(&device, None, Bind::Existing).await.unwrap();
    (directory, device)
}

/// The vault in the encrypted file `copy` (a recovery copy) beside `host`,
/// opened with `host`'s credentials.
fn copy_data(host: &Host, copy: &std::path::Path) -> VaultData {
    let mut credentials = host.vault.lock().unwrap().1.clone();
    let name = copy.file_name().unwrap().to_str().unwrap();
    let (_, vault) = persistence::lookup_vault_in(&host.directory(), &mut credentials, Some(name))
        .unwrap()
        .unwrap();
    vault.data.clone()
}

/// The recovery copies `pm sync recovery-copies` lists for `host`.
fn listed_copies(host: &Host) -> Vec<String> {
    let directory = host.directory();
    let guard = host.vault.lock().unwrap();
    crate::vault::recovery_copies(&directory, &guard.0).unwrap()
}

/// A restored older layout, kept with the newer checkpoint and sync base,
/// never replaces the cloud copy unseen, whatever its counters say: (1)
/// back up, (2) edit item 5 and sync it, (3) restore the backup, (4) edit
/// item 5 differently, item 5 differently and then item 6, or only item 6
/// (also without a sync base, which a delta would need). Editing only item 5 even repeats every counter of the synchronized state
/// (revision, item revisions, next item ID, key block). Storage still
/// records the backup's synchronized state, not the checkpoint's, so the
/// sync uploads nothing and reports a conflict. Its resolution keeps both
/// sides in recovery copies that `pm sync recovery-copies` lists, and a new
/// device receives the resolved state. A restored copy left unedited holds
/// nothing the cloud lacks: it takes the cloud copy without a recovery copy.
/// Deltas resume either way.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_layout_never_replaces_the_cloud_copy_unseen() {
    for case in [
        "only item 5",
        "item 5 then item 6",
        "only item 6",
        "only item 6, no sync base",
        "no edit",
    ] {
        let (a_dir, a, remote) = connected(20).await;
        let saved = tempfile::tempdir().unwrap();
        for name in ["a.enc", "a.enc.storage"] {
            copy_tree(&a_dir.path().join(name), &saved.path().join(name));
        }
        rename(&a, 5, "Synchronized edit");
        requests(&remote);
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        assert_eq!(
            requests(&remote),
            [format!("PUT delta if-match {}", tag(1))],
            "{case}"
        );
        let synchronized = data(&a);

        let restored = restore(a_dir.path(), saved.path(), &a);
        match case {
            "only item 5" => rename(&restored, 5, "Edit after the restore"),
            "item 5 then item 6" => {
                rename(&restored, 5, "Different edit");
                rename(&restored, 6, "Second edit");
                assert!(data(&restored).revision > synchronized.revision);
            }
            "only item 6" => rename(&restored, 6, "Only edit"),
            "only item 6, no sync base" => {
                // The checkpoint's own history tells, as after a full upload
                // that kept no base.
                std::fs::remove_file(crate::cloud::base_path(&path(&restored))).unwrap();
                rename(&restored, 6, "Only edit");
            }
            _ => {}
        }
        let edited = data(&restored);
        if case == "only item 5" {
            assert_eq!(
                (edited.revision, edited.items[&ItemId(5)].revision),
                (
                    synchronized.revision,
                    synchronized.items[&ItemId(5)].revision
                ),
                "the counters repeat"
            );
            assert_ne!(edited, synchronized);
        }

        if case == "no edit" {
            assert_eq!(
                engine::sync(&restored, None, Bind::Existing).await.unwrap(),
                "Downloaded and applied cloud changes"
            );
            assert_eq!(requests(&remote), ["GET"], "the full cloud copy");
            assert_eq!(
                data(&restored).items[&ItemId(5)].entry.name,
                "Synchronized edit"
            );
            assert_eq!(listed_copies(&restored), Vec::<String>::new());
        } else {
            let error = engine::sync_checked(&restored, None, Bind::Existing)
                .await
                .unwrap_err();
            assert!(
                error.message.contains("conflict"),
                "{case}: {}",
                error.message
            );
            assert_eq!(requests(&remote), ["GET"], "{case}: nothing uploaded");
            assert_eq!(data(&restored), edited, "{case}: nothing replaced");
            let (_c_dir, c) = fresh_device(&a).await;
            assert_eq!(
                data(&c).items[&ItemId(5)].entry.name,
                "Synchronized edit",
                "{case}: the cloud keeps the synchronized edit"
            );

            let [local_copy, cloud_copy] = resolve(&restored).await;
            let names =
                |copy: &std::path::Path| copy.file_name().unwrap().to_str().unwrap().to_owned();
            let mut listed = listed_copies(&restored);
            listed.sort();
            let mut expected = vec![names(&local_copy), names(&cloud_copy)];
            expected.sort();
            assert_eq!(listed, expected, "{case}: both copies are listed");
            assert_eq!(
                copy_data(&restored, &cloud_copy).items[&ItemId(5)]
                    .entry
                    .name,
                "Synchronized edit",
                "{case}: the displaced cloud state"
            );
            let local = copy_data(&restored, &local_copy);
            for id in [5, 6] {
                assert_eq!(
                    local.items[&ItemId(id)].entry.name,
                    edited.items[&ItemId(id)].entry.name,
                    "{case}: the restored edits"
                );
            }
            // Every reviewed choice took the cloud's side.
            assert_eq!(
                data(&restored).items[&ItemId(5)].entry.name,
                "Synchronized edit",
                "{case}"
            );
            let (_d_dir, d) = fresh_device(&a).await;
            assert_eq!(
                data(&d),
                data(&restored),
                "{case}: what another device receives"
            );
            remove_copies(&[local_copy, cloud_copy]);
        }

        assert_eq!(
            engine::sync(&restored, None, Bind::Existing).await.unwrap(),
            "Vault is up to date",
            "{case}"
        );
        let (_c_dir, c) = fresh_device(&a).await;
        rename(&restored, 7, "Next edit");
        requests(&remote);
        engine::sync(&restored, None, Bind::Existing).await.unwrap();
        assert!(
            requests(&remote)[0].starts_with("PUT delta if-match"),
            "{case}: deltas resume"
        );
        engine::sync(&c, None, Bind::Existing).await.unwrap();
        assert_eq!(data(&c), data(&restored), "{case}");
    }
}

/// Rewrites the `history` of `host`'s checkpoint file: `None` removes the
/// field, `Some(value)` stores that JSON value.
fn damage_history(host: &Host, value: Option<serde_json::Value>) {
    let file = crate::cloud::binding_path(&path(host));
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let fields = json.as_object_mut().unwrap();
    match value {
        Some(value) => fields.insert("history".into(), value),
        None => fields.remove("history"),
    };
    std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();
}

/// The checkpoint's recorded history, and storage's synced marker and
/// history, of `host`.
fn histories(host: &Host) -> (Option<String>, Option<String>, Option<String>) {
    let binding = crate::cloud::binding(&path(host)).unwrap().unwrap();
    let guard = host.vault.lock().unwrap();
    let synced = guard.0.sync_state().unwrap().synced;
    (
        binding.history,
        synced.map(hex::encode),
        guard.0.sync_history().map(hex::encode),
    )
}

/// Copies `host`'s layout, as a file backup does (manifest and storage).
fn back_up(directory: &std::path::Path) -> tempfile::TempDir {
    let saved = tempfile::tempdir().unwrap();
    for name in ["a.enc", "a.enc.storage"] {
        copy_tree(&directory.join(name), &saved.path().join(name));
    }
    saved
}

/// Syncs `restored`, which must report a conflict after one full download
/// and no upload, resolves it, and checks that the cloud recovery copy keeps
/// item 5 as `cloud_item_5` and that both copies are listed.
async fn conflicts_and_keeps_the_cloud(
    restored: &Host,
    remote: &Mutex<Remote>,
    cloud_item_5: &str,
    case: &str,
) -> [std::path::PathBuf; 2] {
    requests(remote);
    let error = engine::sync_checked(restored, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(
        error.message.contains("conflict"),
        "{case}: {}",
        error.message
    );
    assert_eq!(requests(remote), ["GET"], "{case}: nothing uploaded");
    let [local_copy, cloud_copy] = resolve(restored).await;
    assert_eq!(
        copy_data(restored, &cloud_copy).items[&ItemId(5)]
            .entry
            .name,
        cloud_item_5,
        "{case}: the cloud state is kept"
    );
    let mut listed = listed_copies(restored);
    listed.sort();
    let mut expected = [&local_copy, &cloud_copy]
        .map(|copy| copy.file_name().unwrap().to_str().unwrap().to_owned())
        .to_vec();
    expected.sort();
    assert_eq!(listed, expected, "{case}");
    [local_copy, cloud_copy]
}

/// A full upload may replace the cloud copy only with proof that the local
/// state descends from the checkpoint's. A checkpoint without a well-formed
/// history (as saved when the session ended before its upload could be
/// recorded, a damaged value, or a missing field) proves nothing: (1) back
/// up, (2) edit item 5 and sync, (3) lose the checkpoint's history, (4)
/// restore the backup and edit item 6. The sync uploads nothing and
/// reports a conflict, whose resolution keeps the cloud's item 5.
#[tokio::test(flavor = "multi_thread")]
async fn a_checkpoint_without_proof_of_descent_never_replaces_the_cloud_copy() {
    for (case, value) in [
        ("no history", Some(serde_json::Value::Null)),
        ("malformed history", Some(serde_json::json!("zz"))),
        ("a history of another length", Some(serde_json::json!("ab"))),
        ("missing field", None),
    ] {
        let (a_dir, a, remote) = connected(20).await;
        let saved = back_up(a_dir.path());
        rename(&a, 5, "Synchronized edit");
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        damage_history(&a, value);

        let restored = restore(a_dir.path(), saved.path(), &a);
        rename(&restored, 6, "Only edit");
        let copies =
            conflicts_and_keeps_the_cloud(&restored, &remote, "Synchronized edit", case).await;
        assert_eq!(
            copy_data(&restored, &copies[0]).items[&ItemId(6)]
                .entry
                .name,
            "Only edit",
            "{case}: the restored edit is kept"
        );
        remove_copies(&copies);
        let (_c_dir, c) = fresh_device(&a).await;
        assert_eq!(data(&c), data(&restored), "{case}");
    }
}

/// An unchanged vault found to be the cloud's version records its history
/// when the checkpoint lacks it, so its next edit uploads as before.
#[tokio::test(flavor = "multi_thread")]
async fn an_unchanged_sync_records_a_missing_checkpoint_history() {
    let (_a_dir, a, remote) = connected(20).await;
    let recorded = histories(&a);
    assert!(recorded.0.is_some());
    assert_eq!(recorded.0, recorded.1);
    damage_history(&a, Some(serde_json::Value::Null));
    requests(&remote);
    assert_eq!(
        engine::sync(&a, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    assert_eq!(histories(&a), recorded, "repaired");
    rename(&a, 5, "Next edit");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
}

/// A download converts to a layout that storage marks synced, and its
/// checkpoint names that history in the same step: an edit before its first
/// sync uploads, and a restored older copy of it conflicts.
#[tokio::test(flavor = "multi_thread")]
async fn a_downloaded_copy_records_its_history_when_it_converts() {
    let (_a_dir, a, remote) = connected(20).await;
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let download = engine::download(&a, &id, false).await.unwrap();
    let c_dir = tempfile::tempdir().unwrap();
    let filename = download.install(c_dir.path()).unwrap();
    assert_eq!(
        crate::cloud::binding(&c_dir.path().join(&filename))
            .unwrap()
            .unwrap()
            .history,
        None,
        "not converted yet"
    );
    std::fs::rename(c_dir.path().join(&filename), c_dir.path().join("a.enc")).unwrap();
    std::fs::rename(
        crate::cloud::binding_path(&c_dir.path().join(&filename)),
        crate::cloud::binding_path(&c_dir.path().join("a.enc")),
    )
    .unwrap();
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, vault) = persistence::lookup_vault_in(c_dir.path(), &mut credentials, Some("a.enc"))
        .unwrap()
        .unwrap();
    let c = Host {
        url: a.url.clone(),
        vault: Mutex::new((vault, credentials)),
    };
    let (recorded, synced, history) = histories(&c);
    assert!(recorded.is_some(), "recorded on conversion");
    assert_eq!((&recorded, &synced), (&history, &history));

    let saved = back_up(c_dir.path());
    rename(&c, 5, "Edit before the first sync");
    requests(&remote);
    assert_eq!(
        engine::sync(&c, None, Bind::Existing).await.unwrap(),
        "Uploaded encrypted vault changes"
    );
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(1))]);

    let restored = restore(c_dir.path(), saved.path(), &c);
    rename(&restored, 6, "Edit after the restore");
    remove_copies(
        &conflicts_and_keeps_the_cloud(
            &restored,
            &remote,
            "Edit before the first sync",
            "downloaded",
        )
        .await,
    );
}

/// A resolution's merge has not reached the cloud: its checkpoint names the
/// merge's history without storage marking it synced. Exactly that state
/// may replace the reviewed version after a failed follow-up upload, but a
/// restored older layout still conflicts.
#[tokio::test(flavor = "multi_thread")]
async fn a_resolution_authorizes_only_its_own_merge() {
    for restore_first in [false, true] {
        let (a_dir, a, remote) = connected(20).await;
        let saved = back_up(a_dir.path());
        let (_b_dir, b) = second_device(&a, &a.url);
        rename(&b, 5, "From B");
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        rename(&a, 5, "From A");
        let (resolved, copies) = resolve_with(&a, || remote.lock().unwrap().fail_uploads = 1).await;
        assert!(!resolved.synced, "the follow-up upload failed");
        remove_copies(&copies);
        let (recorded, synced, history) = histories(&a);
        assert_eq!(recorded, history, "the merge is authorized");
        assert_ne!(synced, history, "but not marked synced");
        if restore_first {
            let restored = restore(a_dir.path(), saved.path(), &a);
            rename(&restored, 6, "Edit after the restore");
            remove_copies(
                &conflicts_and_keeps_the_cloud(&restored, &remote, "From B", "after a resolution")
                    .await,
            );
        } else {
            requests(&remote);
            assert_eq!(
                engine::sync(&a, None, Bind::Existing).await.unwrap(),
                "Uploaded encrypted vault changes"
            );
            assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
            let (recorded, synced, history) = histories(&a);
            assert_eq!((&recorded, &synced), (&history, &history));
        }
    }
}

/// A backup that already held unsynchronized edits is not an earlier
/// synchronized state: restored unedited, it conflicts instead of taking
/// the cloud copy, and the resolution keeps both.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_backup_with_unsynchronized_edits_conflicts() {
    let (a_dir, a, remote) = connected(20).await;
    rename(&a, 3, "Unsynchronized at the backup");
    let saved = back_up(a_dir.path());
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&a, 5, "Later edit");
    engine::sync(&a, None, Bind::Existing).await.unwrap();

    let restored = restore(a_dir.path(), saved.path(), &a);
    let copies = conflicts_and_keeps_the_cloud(&restored, &remote, "Later edit", "unsynced").await;
    assert_eq!(
        copy_data(&restored, &copies[0]).items[&ItemId(3)]
            .entry
            .name,
        "Unsynchronized at the backup"
    );
    remove_copies(&copies);
}

/// A compaction starts a new storage generation but keeps the storage
/// history the sync base is bound to: the next edit still travels as a
/// delta, and another device applies it. (An automatic compaction, done by
/// the edit itself: the next test.)
#[tokio::test(flavor = "multi_thread")]
async fn a_compaction_keeps_the_sync_delta_base() {
    let (_a_dir, a, remote) = connected(20).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&a, 1, "Before compaction");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let before = histories(&a);
    {
        // Unsynchronized changes that the compaction folds into the new
        // checkpoint: a purged item and a new one.
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        assert!(vault.delete_entry(Target::Id(3), credentials).unwrap());
        assert!(vault.purge_trash(None, credentials).unwrap());
        vault
            .add_entry(
                crate::types::PasswordEntry {
                    name: "Added before compaction".into(),
                    username: None,
                    password: "p".into(),
                    url: None,
                    notes: None,
                    copy: false,
                },
                credentials,
            )
            .unwrap();
        vault.compact_storage(credentials).unwrap();
    }
    assert_ne!(histories(&a), before, "the changes moved the history on");
    let before = histories(&a);
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault.compact_storage(credentials).unwrap();
    }
    assert_eq!(histories(&a), before, "the history and marker are kept");
    rename(&a, 2, "After compaction");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert!(!data(&b).items.contains_key(&ItemId(3)));
}

fn chain_at(seq: u32, delta_bytes: u64, anchor_bytes: u64) -> Position {
    Position {
        anchor: [1; 32],
        last: [2; 32],
        seq,
        delta_bytes,
        anchor_bytes,
    }
}

/// A quarter of a large anchor exceeds what the server accepts as one
/// delta. Such a change must become a full snapshot: the server would refuse
/// the delta on every retry.
#[test]
fn a_delta_never_exceeds_the_servers_limit() {
    let at = chain_at(0, 0, 100 << 20);
    assert!(at.room_for(MAX_DELTA as usize));
    assert!(!at.room_for(MAX_DELTA as usize + 1));
}

/// A chain takes up to 1,024 deltas while they stay within half of its
/// anchor, and no delta larger than a quarter of the anchor.
#[test]
fn a_chain_takes_up_to_1024_deltas_within_half_of_its_anchor() {
    let anchor_bytes = 4 << 20;
    let at = |seq, delta_bytes| chain_at(seq, delta_bytes, anchor_bytes);
    assert!(at(32, 32 << 10).room_for(1024));
    assert!(at(1023, 0).room_for(1024));
    assert!(!at(1024, 0).room_for(1024));
    assert!(at(10, anchor_bytes / 2 - 1024).room_for(1024));
    assert!(!at(10, anchor_bytes / 2 - 1023).room_for(1024));
    assert!(at(0, 0).room_for(anchor_bytes as usize / 4));
    assert!(!at(0, 0).room_for(anchor_bytes as usize / 4 + 1));
}

/// The edit that itself reaches the frame bound is written into the new
/// checkpoint rather than as a frame. Deltas are derived from item
/// revisions against the sync base, and the base stays bound to the storage
/// history, which compaction keeps: that edit and the ones after it still
/// upload as deltas, and the other device applies each.
#[tokio::test(flavor = "multi_thread")]
async fn an_edit_that_triggers_the_automatic_compaction_still_uploads_a_delta() {
    // Enough items that ten deltas stay within the chain's size budget.
    let (a_dir, a, remote) = connected(300).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let generation = || {
        let names = std::fs::read_dir(a_dir.path().join("a.enc.storage")).unwrap();
        let mut checkpoints: Vec<_> = names
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".checkpoint"))
            .collect();
        assert_eq!(checkpoints.len(), 1);
        checkpoints.pop().unwrap()
    };
    persistence::compact_frames(4);
    let mut compacted = Vec::new();
    for edit in 1..=10 {
        let before = generation();
        rename(&a, 1 + edit % 5, &format!("Edit {edit}"));
        if generation() != before {
            compacted.push(edit);
        }
        requests(&remote);
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        let sent = requests(&remote);
        let uploads: Vec<_> = sent.iter().filter(|r| r.starts_with("PUT")).collect();
        assert_eq!(uploads.len(), 1, "{sent:?}");
        assert!(
            uploads[0].starts_with("PUT delta "),
            "edit {edit}: {sent:?}"
        );
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        assert_eq!(data(&b), data(&a));
    }
    persistence::compact_frames(1024);
    assert_eq!(compacted, [5, 10], "each fifth edit compacts");
}

/// Kept strength scores are derived data: the audit that keeps them makes
/// no commit, so nothing uploads and the other device sees no change. A
/// password changed elsewhere and applied here is scored afresh, and that
/// score is kept for the next unlock.
#[tokio::test(flavor = "multi_thread")]
async fn kept_strength_scores_never_sync_and_applied_passwords_are_rescored() {
    let (a_dir, a, remote) = connected(20).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    // The weak items an audit reports, and how many passwords it scored.
    let audit = |vault: &Vault| -> (Vec<usize>, usize) {
        crate::vault::audit::SCORED.set(0);
        let report = vault
            .audit_snapshot(&AuditOptions::default())
            .findings(None, None);
        let mut weak: Vec<_> = report.weak.iter().map(|label| label.id).collect();
        weak.sort_unstable();
        (weak, crate::vault::audit::SCORED.take())
    };
    let weak = |host: &Host| audit(&host.vault.lock().unwrap().0);
    // An unlock of `a` from its own storage.
    let reopened = || {
        let mut credentials = a.vault.lock().unwrap().1.clone();
        persistence::lookup_vault_in(a_dir.path(), &mut credentials, Some("a.enc"))
            .unwrap()
            .unwrap()
            .1
    };
    let (found, scored) = weak(&a);
    assert!(found.contains(&3) && scored > 0);
    assert!(weak(&b).0.contains(&3));
    assert_eq!(audit(&reopened()), (found.clone(), 0), "kept and recalled");
    let before = (histories(&a), data(&a));
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let sent = requests(&remote);
    assert!(
        sent.iter().all(|request| !request.starts_with("PUT")),
        "{sent:?}"
    );
    assert_eq!((histories(&a), data(&a)), before);

    {
        let mut guard = b.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        assert!(
            vault
                .update_entry_with_limit(
                    crate::types::EntryUpdate {
                        target: Target::Id(3),
                        update: crate::types::EntryChanges::default(),
                        password: Some("Cedar-Lantern-Quartz-9274!".into()),
                    },
                    credentials,
                    0,
                )
                .unwrap()
        );
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    let (applied, scored) = weak(&a);
    assert!(!applied.contains(&3), "the applied password is scored");
    assert!(applied.contains(&4));
    assert_eq!(scored, 1, "only the applied password");
    assert_eq!(audit(&reopened()), (applied, 0), "its score is kept too");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_installs_the_anchor_and_applies_the_chain() {
    let (_a_dir, a, remote) = connected(50).await;
    rename(&a, 1, "Changed");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let download = engine::download(&a, &id, false).await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    let filename = download.install(directory.path()).unwrap();
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let (_, vault) =
        persistence::lookup_vault_in(directory.path(), &mut credentials, Some(&filename))
            .unwrap()
            .unwrap();
    let c = Host {
        url: a.url.clone(),
        vault: Mutex::new((vault, credentials)),
    };
    requests(&remote);
    engine::sync(&c, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(1))]);
    assert_eq!(data(&c), data(&a));
}

/// Every way a server can misuse the chain is detected; the receiving vault
/// stays exactly as it was and reports a sync error.
#[tokio::test(flavor = "multi_thread")]
async fn tampered_reordered_dropped_replayed_and_spliced_deltas_are_rejected() {
    for attack in ["tamper", "reorder", "drop", "replay", "splice", "foreign"] {
        let (_a_dir, a, remote) = connected(40).await;
        let (_b_dir, b) = second_device(&a, &a.url);
        for id in 1..=3 {
            rename(&a, id, &format!("Edit {id}"));
            engine::sync(&a, None, Bind::Existing).await.unwrap();
        }
        let before = data(&b);
        let file = snapshot(&b);
        {
            let mut remote = remote.lock().unwrap();
            match attack {
                "tamper" => {
                    let last = remote.deltas[1].1.len() - 1;
                    remote.deltas[1].1[last] ^= 1;
                }
                "reorder" => {
                    let (first, second) = (remote.deltas[0].1.clone(), remote.deltas[1].1.clone());
                    remote.deltas[0].1 = second;
                    remote.deltas[1].1 = first;
                }
                "drop" => {
                    remote.deltas.remove(1);
                }
                "replay" => {
                    let replayed = remote.deltas[0].1.clone();
                    remote.version += 1;
                    let version = remote.version;
                    remote.deltas.push((version, replayed));
                }
                "splice" | "foreign" => {
                    // A record from another chain of the same vault, or a
                    // record of another vault's chain at the same position.
                    let other = if attack == "splice" {
                        let mut vault = b.vault.lock().unwrap();
                        let (vault, credentials) = &mut *vault;
                        let anchor = Position::anchor(&"ab".repeat(32), 1 << 20).unwrap();
                        vault
                            .encode_delta(
                                credentials,
                                BaseState {
                                    position: Position {
                                        seq: 1,
                                        ..anchor.clone()
                                    },
                                    ..BaseState::of(vault, anchor)
                                },
                            )
                            .unwrap()
                            .unwrap()
                            .bytes
                    } else {
                        let mut record = remote.deltas[1].1.clone();
                        record[8] ^= 1; // vault ID
                        record
                    };
                    remote.deltas[1].1 = other;
                }
                _ => unreachable!(),
            }
        }
        requests(&remote);
        let error = engine::sync_checked(&b, None, Bind::Existing)
            .await
            .unwrap_err();
        assert!(error.stuck.is_some(), "{attack}: {}", error.message);
        // The incremental attempt fails over to the full chain, which fails too.
        assert_eq!(
            requests(&remote),
            [format!("GET if-none-match {}", tag(1)), "GET".to_owned()],
            "{attack}"
        );
        assert_eq!(data(&b), before, "{attack}");
        assert_eq!(snapshot(&b), file, "{attack}");
    }
}

/// A server that serves an older chain (a rollback of its storage) is
/// detected as a rolled-back snapshot is today.
#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_chain_is_detected_and_needs_review() {
    let (_a_dir, a, remote) = connected(20).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    for id in 1..=3 {
        rename(&a, id, &format!("Edit {id}"));
        engine::sync(&a, None, Bind::Existing).await.unwrap();
    }
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    let before = data(&b);
    // Restore the server to the state after the first delta: the device's
    // version is no longer in the chain, so it is served the full chain.
    remote.lock().unwrap().deltas.truncate(1);
    let error = engine::sync_checked(&b, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(
        error
            .message
            .starts_with(crate::vault::sync::ROLLBACK_PREFIX),
        "{}",
        error.message
    );
    assert_eq!(data(&b), before);
}

/// Missing local base and a gap both fall back to the full chain.
#[tokio::test(flavor = "multi_thread")]
async fn gaps_fall_back_to_the_full_chain() {
    let (_a_dir, a, remote) = connected(30).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "One");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&a, 2, "Two");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    // B lost its sync base: the next record does not start at its file.
    std::fs::remove_file(crate::cloud::base_path(&path(&b))).unwrap();
    requests(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("GET if-none-match {}", tag(2)), "GET".to_owned()]
    );
    assert_eq!(data(&b), data(&a));
    // The full download left a fresh base: the next change is incremental.
    rename(&a, 3, "Three");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    requests(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("GET if-none-match {}", tag(3))]);
    assert_eq!(data(&b), data(&a));
}

/// Two devices editing concurrently: the second delta is rejected by the
/// compare-and-swap, the conflict is reviewed against the reconstructed
/// cloud state, and the resolution uploads a full snapshot.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_deltas_go_through_conflict_review() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    // B needs a sync base to describe its own edit as a delta.
    rename(&a, 2, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    rename(&a, 1, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&b, 1, "From B");
    requests(&remote);
    let error = engine::sync_checked(&b, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.message.contains("conflict"), "{}", error.message);
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2)), "GET".to_owned()]
    );
    let review = engine::review(&b, None).await.unwrap();
    assert_eq!(review.items.len(), 1);
    let choices = review.items[0]
        .fields
        .iter()
        .map(|field| crate::cloud::Choice {
            id: 1,
            field: field.field.clone(),
            side: crate::cloud::Side::Remote,
        })
        .collect();
    let resolved = engine::resolve(
        &b,
        None,
        crate::cloud::Resolution {
            token: review.token,
            choices,
        },
    )
    .await
    .unwrap();
    assert!(resolved.synced, "{}", resolved.message);
    // The merged state is not a revision difference of the cloud base.
    let log = requests(&remote);
    assert!(log.iter().any(|r| r.starts_with("PUT if-match")), "{log:?}");
    assert_eq!(
        b.vault.lock().unwrap().0.item(1).unwrap().entry.name,
        "From A"
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    drop(b_dir);
}

/// Differential check: a delta derived from any sequence of edits, applied to
/// the base, reproduces the sender's state exactly.
#[test]
fn deltas_reproduce_the_sender_state() {
    let (_directory, mut vault, mut credentials) =
        crate::vault::test::persist_fixture(Vault::from_entries(entries(60), None), "d.enc");
    let base_data = vault.data.clone();
    let position = Position::anchor(&"cd".repeat(32), 1 << 20).unwrap();
    let base = BaseState::of(&vault, position.clone());
    for round in 0..20 {
        let id = 1 + (round * 7) % 60;
        match round % 3 {
            0 => {
                vault
                    .update_entry_with_limit(
                        crate::types::EntryUpdate {
                            target: Target::Id(id),
                            update: crate::types::EntryChanges {
                                name: Some(format!("Round {round}")),
                                ..Default::default()
                            },
                            password: None,
                        },
                        &mut credentials,
                        0,
                    )
                    .unwrap();
            }
            1 => {
                vault
                    .add_entry(
                        crate::types::PasswordEntry {
                            name: format!("Added {round}"),
                            username: None,
                            password: "p".into(),
                            url: None,
                            notes: None,
                            copy: false,
                        },
                        &mut credentials,
                    )
                    .unwrap();
            }
            _ => {
                vault
                    .delete_entry(Target::Id(id), &mut credentials)
                    .unwrap();
            }
        }
    }
    vault.purge_trash(None, &mut credentials).unwrap();
    let delta = vault
        .encode_delta(&credentials, base.clone())
        .unwrap()
        .unwrap();
    let (record, after) = (delta.bytes, delta.after);
    assert_eq!(after.position.seq, 1);
    let blobs = vault.store.blob_dir(&credentials).unwrap();
    let (overlay, folded, revision, next_item_id) = fold(
        &base_data,
        &credentials,
        &blobs,
        position.clone(),
        std::slice::from_ref(&record),
    )
    .unwrap();
    assert_eq!(folded, after.position);
    let mut rebuilt = base_data.clone();
    adopt(&mut rebuilt, overlay, revision, next_item_id);
    assert_eq!(rebuilt, vault.data);

    // The record is bound to its position and authenticated.
    let shifted = Position {
        last: [9; 32],
        ..position.clone()
    };
    assert_eq!(
        fold(
            &base_data,
            &credentials,
            &blobs,
            shifted,
            std::slice::from_ref(&record)
        )
        .err(),
        Some(ChainError::Gap)
    );
    let mut tampered = record.clone();
    tampered[FIXED + 30] ^= 1;
    assert_eq!(
        fold(
            &base_data,
            &credentials,
            &blobs,
            position.clone(),
            &[tampered]
        )
        .err(),
        Some(ChainError::Gap)
    );
    let other = crate::vault::test::key(7);
    assert_eq!(
        fold(
            &base_data,
            &other,
            &blobs,
            position.clone(),
            std::slice::from_ref(&record)
        )
        .err(),
        Some(ChainError::Gap)
    );
    // Applied to a different state, the summary does not match.
    let mut diverged = base_data.clone();
    diverged.items.get_mut(&ItemId(50)).unwrap().revision += 1;
    assert!(matches!(
        fold(&diverged, &credentials, &blobs, position, &[record]),
        Err(ChainError::Rejected(_))
    ));
}

#[test]
fn the_sync_base_is_sealed_compact_and_bound_to_its_checkpoint() {
    let (_directory, vault, credentials) =
        crate::vault::test::persist_fixture(Vault::from_entries(entries(1000), None), "b.enc");
    let digest = "ef".repeat(32);
    let state = vault.sync_base_at_anchor(&digest, 4096).unwrap();
    let version = "12".repeat(32);
    let own = crate::encryption::key_block(&credentials).unwrap().digest();
    let history = vault.sync_history().unwrap();
    assert!(vault.mark_synced(history).unwrap());
    let sealed = vault
        .seal_sync_base(
            &credentials,
            &version,
            &digest,
            (state.clone(), history),
            own,
        )
        .unwrap();
    // Two varints per item (ID step and revision): about two bytes each.
    assert_eq!(state.items.len(), 1000);
    assert!(
        sealed.len() < 300 + 2 * 1000 + 100,
        "{} bytes",
        sealed.len()
    );
    let opened = SyncBase::open(&credentials, &vault.data.vault_id, &sealed).unwrap();
    assert_eq!(
        (opened.state.clone(), opened.history),
        (state.clone(), history)
    );
    assert_eq!(
        (opened.version.as_str(), opened.digest.as_str()),
        (version.as_str(), digest.as_str())
    );
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(SyncBase::open(&credentials, &vault.data.vault_id, &tampered).is_none());
    assert!(SyncBase::open(&credentials, &[3; 16], &sealed).is_none());
    let other = crate::vault::test::key(9);
    assert!(SyncBase::open(&other, &vault.data.vault_id, &sealed).is_none());
    // The synchronized key block is authenticated: changing it in the
    // cleartext header makes the base unreadable.
    let mut relabeled = sealed.clone();
    relabeled[30] ^= 1;
    assert!(SyncBase::open(&credentials, &vault.data.vault_id, &relabeled).is_none());
    // A base synchronized under another key block (the cloud's, before a
    // local credential change) never yields a delta.
    let earlier = vault
        .seal_sync_base(
            &credentials,
            &version,
            &digest,
            (state.clone(), history),
            [7; 32],
        )
        .unwrap();
    // Nor does a base for a state this one does not descend from.
    let elsewhere = vault
        .seal_sync_base(
            &credentials,
            &version,
            &digest,
            (state.clone(), [9; 32]),
            own,
        )
        .unwrap();
    // A base for another checkpoint is never used for a delta.
    let mut changed = vault;
    let mut key = credentials.clone();
    changed.delete_entry(Target::Id(1), &mut key).unwrap();
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&sealed),
        (Some("34".repeat(32).as_str()), Some(digest.as_str())),
    );
    assert!(outgoing.delta.is_none());
    assert!(changed.sync_base_at_anchor(&digest, 4096).is_some());
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&earlier),
        (Some(version.as_str()), Some(digest.as_str())),
    );
    assert!(
        outgoing.delta.is_none(),
        "another key block needs a full snapshot"
    );
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&elsewhere),
        (Some(version.as_str()), Some(digest.as_str())),
    );
    assert!(
        outgoing.delta.is_none(),
        "another history needs a full snapshot"
    );
    let outgoing = changed.prepare_sync_upload(
        &key,
        Some(&sealed),
        (Some(version.as_str()), Some(digest.as_str())),
    );
    assert!(outgoing.delta.is_some());
}

#[test]
fn varints_round_trip() {
    for value in [0, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
        let mut out = Vec::new();
        put_varint(&mut out, value);
        let mut slice = &out[..];
        assert_eq!(take_varint(&mut slice), Some(value));
        assert!(slice.is_empty());
    }
    assert_eq!(take_varint(&mut &[0x80u8][..]), None);
}

#[test]
fn delta_records_are_never_vault_files() {
    let record = [
        DELTA_MAGIC.as_slice(),
        &[FORMAT, 0, 0, 0],
        &[0; FIXED - 8 + SEAL + PREFIX],
    ]
    .concat();
    assert!(is_delta(&record));
    assert!(crate::encryption::validate_vault_header(&record).is_err());
}

fn block(host: &Host) -> [u8; 32] {
    crate::encryption::key_block(&host.vault.lock().unwrap().1)
        .unwrap()
        .digest()
}

fn rekey(host: &Host, password: &PasswordType) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    vault.rekey(credentials, password.clone()).unwrap();
}

/// Opens `host`'s storage from disk with a password alone: it succeeds only
/// when the stored key block wraps the data key under that password.
fn reopen(directory: &std::path::Path, host: &Host, password: &PasswordType) -> VaultData {
    let filename = host.vault.lock().unwrap().0.metadata.filename.clone();
    let (_, reopened) =
        persistence::lookup_vault_in(directory, &mut password.clone().into(), Some(&filename))
            .unwrap()
            .expect("the stored key block opens with this password");
    reopened.data
}

/// A credential change is one full snapshot; every device holding the data
/// key adopts its key block, whether it downloads that snapshot alone (C) or
/// as the anchor of a chain whose deltas were uploaded after the change (B),
/// and its local storage then opens with the new password. Deltas resume.
/// After a rotation the other device's session cannot read the cloud copy.
#[tokio::test(flavor = "multi_thread")]
async fn credential_changes_travel_as_one_snapshot_and_rotations_need_credentials() {
    let (_a_dir, a, remote) = connected(300).await;
    let (b_dir, b) = second_device(&a, &a.url);
    let (c_dir, c) = second_device(&a, &a.url);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(1))]);
    engine::sync(&c, None, Bind::Existing).await.unwrap();
    requests(&remote);
    assert_eq!(data(&c), data(&a));
    assert_eq!(block(&c), block(&a));
    assert_eq!(reopen(c_dir.path(), &c, &password), data(&a));

    // A's first edit after the change goes up as a delta before B has seen
    // the change, so B receives the new key block only as the chain anchor.
    rename(&a, 4, "After the credential change");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    assert_ne!(block(&b), block(&a));
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        block(&b),
        block(&a),
        "B's session adopted the anchor's key block"
    );
    assert_eq!(
        reopen(b_dir.path(), &b, &password),
        data(&a),
        "B's storage persisted the anchor's key block"
    );

    rename(&a, 5, "Deltas resume");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);
    assert_eq!(data(&b), data(&a));

    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault.rotate_data_key(credentials, &password).unwrap();
    }
    rename(&a, 6, "After rotation");
    let old_key = remote.lock().unwrap().write_key.clone();
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    // The snapshot under the new data key proves the old write key and
    // replaces it in the same commit.
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(4))]);
    assert_ne!(remote.lock().unwrap().write_key, old_key);
    rename(&a, 7, "Deltas resume after rotation");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(5))]
    );
    let before = data(&b);
    let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
    assert!(error.contains("rotated on another device"), "{error}");
    assert_eq!(data(&b), before, "local vault preserved");
    // B's own edit cannot replace the rotated copy: its write key is the old one.
    rename(&b, 8, "Stale key");
    let error = engine::sync_checked(&b, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.stuck.is_some(), "{}", error.message);
    assert_eq!(
        data(&a).items[&ItemId(7)].entry.name,
        "Deltas resume after rotation"
    );
}

/// Deltas reference attachments as blobs instead of carrying them: the
/// server is asked for (and sent) only the blobs it or a device lacks, an
/// edit next to an attachment moves no attachment bytes, and each device
/// keeps the content as its own local blob.
#[tokio::test(flavor = "multi_thread")]
async fn attachments_travel_once_as_blobs_and_deltas_only_reference_them() {
    let (a_dir, a, remote) = connected(20).await;
    let (b_dir, b) = second_device(&a, &a.url);
    let blobs = |directory: &std::path::Path, name: &str| {
        std::fs::read_dir(directory.join(format!("{name}.storage")).join("blobs"))
            .map_or(0, |entries| entries.count())
    };
    let content = Zeroizing::new((0..300_000u32).map(|i| (i % 253) as u8).collect::<Vec<_>>());
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .add_attachment(&Target::Id(4), "scan.pdf", content.clone(), credentials)
            .unwrap();
    }
    transferred(&remote);
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    // The server names the blob it lacks; the delta is sent again after it.
    assert_eq!(
        requests(&remote),
        [
            format!("PUT delta if-match {}", tag(1)),
            "PUT blob".to_owned(),
            format!("PUT delta if-match {}", tag(1)),
        ]
    );
    let (up, _) = transferred(&remote);
    assert!(
        up < content.len() + 8 * 1024,
        "the content is sent once: {up} bytes"
    );
    assert_eq!(remote.lock().unwrap().blobs.len(), 1);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("GET if-none-match {}", tag(1)),
            "GET blob".to_owned()
        ]
    );
    assert_eq!(data(&b), data(&a));
    assert_eq!(blobs(b_dir.path(), "device.enc"), 1);
    {
        let (vault, _) = &*b.vault.lock().unwrap();
        assert_eq!(
            *vault.attachment_data(&Target::Id(4), "scan.pdf").unwrap(),
            *content
        );
    }
    // B edits the item: the delta references the blob the server holds, and
    // A applies it with the blob it already has.
    transferred(&remote);
    rename(&b, 4, "Renamed on B");
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT delta if-match {}", tag(2)),
            format!("GET if-none-match {}", tag(2)),
        ]
    );
    let (up, down) = transferred(&remote);
    assert!(up < 4096 && down < 4096, "{up} up, {down} down");
    assert_eq!(data(&a), data(&b));
    assert_eq!(blobs(a_dir.path(), "a.enc"), 1);
    // A full snapshot still embeds the content, so a new device needs no blobs.
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let download = engine::download(&a, &id, false).await.unwrap();
    let directory = tempfile::tempdir().unwrap();
    download.install(directory.path()).unwrap();
    assert_eq!(requests(&remote), ["GET".to_owned()]);
    // Removing it on A removes B's blob once B applies the change.
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .remove_attachment(&Target::Id(4), "scan.pdf", credentials)
            .unwrap();
    }
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(blobs(a_dir.path(), "a.enc"), 0);
    assert_eq!(blobs(b_dir.path(), "device.enc"), 0);
}

/// An attachment removed while the delta that adds it is in flight deletes
/// its blob in the removing commit. The server then asks for the blob, which
/// this device no longer has: the server keeps nothing of that delta, and
/// the next sync uploads the state without the attachment.
#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_removed_during_its_upload_is_never_half_sent() {
    let (a_dir, a, remote) = connected(20).await;
    let (_b_dir, b) = second_device(&a, &a.url);
    let content = Zeroizing::new((0..50_000u32).map(|i| (i % 241) as u8).collect::<Vec<_>>());
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .add_attachment(&Target::Id(4), "scan.pdf", content, credentials)
            .unwrap();
    }
    assert_eq!(blob_count(a_dir.path(), "a.enc"), 1);
    requests(&remote);
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    remote.lock().unwrap().hold = Some((arrived, released));
    let (synced, ()) = tokio::join!(engine::sync(&a, None, Bind::Existing), async {
        tokio::task::spawn_blocking(move || arrival.recv().unwrap())
            .await
            .unwrap();
        {
            let mut guard = a.vault.lock().unwrap();
            let (vault, credentials) = &mut *guard;
            vault
                .remove_attachment(&Target::Id(4), "scan.pdf", credentials)
                .unwrap();
        }
        release.send(()).unwrap();
    });
    assert!(synced.is_err(), "{synced:?}");
    assert_eq!(blob_count(a_dir.path(), "a.enc"), 0);
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    {
        let remote = remote.lock().unwrap();
        assert!(remote.blobs.is_empty() && remote.deltas.is_empty());
    }
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1))]
    );
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert!(data(&b).items[&ItemId(4)].attachments.is_empty());
}

/// The blob files in the storage of the vault file `name` in `directory`.
fn blob_count(directory: &std::path::Path, name: &str) -> usize {
    std::fs::read_dir(directory.join(format!("{name}.storage")).join("blobs"))
        .map_or(0, |entries| entries.count())
}

/// Adds the attachment `name` holding `content` to item `id` of `host`.
fn attach(host: &Host, id: usize, name: &str, content: &[u8]) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    vault
        .add_attachment(
            &Target::Id(id),
            name,
            Zeroizing::new(content.to_vec()),
            credentials,
        )
        .unwrap();
}

/// The content of attachment `name` on item `id` of `host`.
fn attachment(host: &Host, id: usize, name: &str) -> Vec<u8> {
    let (vault, _) = &*host.vault.lock().unwrap();
    vault
        .attachment_data(&Target::Id(id), name)
        .unwrap()
        .to_vec()
}

/// Applying cloud deltas commits one transaction (`Change::Apply`), which
/// stores incoming attachments as blobs before the frame names them and
/// releases the references of attachments it replaces or removes: an added
/// attachment stays readable after reopening, an edit next to it rewrites
/// no blob, a blob two items share survives removing one, and removing the
/// last reference (attachment or purged item) deletes the blob.
#[tokio::test(flavor = "multi_thread")]
async fn applied_deltas_store_and_release_attachment_blobs() {
    let (_a_dir, a, remote) = connected(300).await;
    let (b_dir, b) = second_device(&a, &a.url);
    let content = b"scanned page".repeat(40);
    let other = b"another page".repeat(40);
    let delta = |remote: &Mutex<Remote>| {
        let sent = requests(remote);
        assert!(
            sent.iter().any(|r| r.starts_with("PUT delta"))
                && !sent.iter().any(|r| r.starts_with("PUT if")),
            "{sent:?}"
        );
    };

    attach(&a, 4, "scan.pdf", &content);
    attach(&a, 5, "copy.pdf", &content);
    attach(&a, 6, "other.pdf", &other);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delta(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(blob_count(b_dir.path(), "device.enc"), 2, "one per content");
    let reopened = reopen_host(b_dir.path(), "device.enc", &b);
    assert_eq!(attachment(&reopened, 4, "scan.pdf"), content);
    assert_eq!(attachment(&reopened, 6, "other.pdf"), other);
    drop(reopened);

    // A rename next to an attachment keeps its blob as it is.
    let blobs_before = blob_files(b_dir.path(), "device.enc");
    rename(&a, 4, "Renamed on A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delta(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(blob_files(b_dir.path(), "device.enc"), blobs_before);

    // Removing one of two references keeps the shared blob.
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .remove_attachment(&Target::Id(4), "scan.pdf", credentials)
            .unwrap();
    }
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delta(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(blob_count(b_dir.path(), "device.enc"), 2);
    assert_eq!(attachment(&b, 5, "copy.pdf"), content);

    // Purging the items that hold the last references deletes both blobs.
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        for id in [5, 6] {
            assert!(vault.delete_entry(Target::Id(id), credentials).unwrap());
        }
        assert!(vault.purge_trash(None, credentials).unwrap());
    }
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    delta(&remote);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(blob_count(b_dir.path(), "device.enc"), 0);
}

/// The blob file names of the vault file `name` in `directory`, sorted.
fn blob_files(directory: &std::path::Path, name: &str) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> =
        std::fs::read_dir(directory.join(format!("{name}.storage")).join("blobs"))
            .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
            .unwrap_or_default();
    names.sort();
    names
}

/// `host`'s vault file `name` in `directory`, opened again from disk.
fn reopen_host(directory: &std::path::Path, name: &str, host: &Host) -> Host {
    let mut credentials = host.vault.lock().unwrap().1.clone();
    let (_, vault) = persistence::lookup_vault_in(directory, &mut credentials, Some(name))
        .unwrap()
        .unwrap();
    Host {
        url: host.url.clone(),
        vault: Mutex::new((vault, credentials)),
    }
}

/// A restored layout's conflict keeps both sides' attachments: the
/// restored layout holds attachment X (synchronized before the backup); the
/// cloud also has Y, added after it. Resolution keeps both recovery copies
/// self-contained (each opens with its attachments readable, though it has
/// no blobs of its own until opened), and the resolved vault, which takes
/// the cloud's side, keeps X's blob and stores Y's, readable after reopening.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_layout_conflict_keeps_attachments_on_both_sides() {
    let (a_dir, a, remote) = connected(200).await;
    let x = b"attachment x".repeat(50);
    let y = b"attachment y".repeat(50);
    attach(&a, 5, "x.pdf", &x);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let saved = back_up(a_dir.path());
    attach(&a, 6, "y.pdf", &y);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let sent = requests(&remote);
    assert!(sent.last().unwrap().starts_with("PUT delta"), "{sent:?}");

    let restored = restore(a_dir.path(), saved.path(), &a);
    assert_eq!(blob_count(a_dir.path(), "a.enc"), 1, "the backup's blob");
    rename(&restored, 7, "Edit after the restore");
    let [local_copy, cloud_copy] = resolve(&restored).await;

    for (copy, expected) in [
        (&local_copy, vec![("x.pdf", 5, &x)]),
        (&cloud_copy, vec![("x.pdf", 5, &x), ("y.pdf", 6, &y)]),
    ] {
        let name = copy.file_name().unwrap().to_str().unwrap();
        let opened = reopen_host(&restored.directory(), name, &restored);
        for (attachment_name, id, content) in expected {
            assert_eq!(
                attachment(&opened, id, attachment_name),
                *content,
                "{name}: {attachment_name}"
            );
        }
    }
    let local = copy_data(&restored, &local_copy);
    assert!(local.items[&ItemId(6)].attachments.is_empty());

    assert_eq!(attachment(&restored, 5, "x.pdf"), x);
    assert_eq!(attachment(&restored, 6, "y.pdf"), y);
    assert_eq!(blob_count(a_dir.path(), "a.enc"), 2);
    drop(restored);
    let reopened = reopen_host(a_dir.path(), "a.enc", &a);
    assert_eq!(attachment(&reopened, 5, "x.pdf"), x);
    assert_eq!(attachment(&reopened, 6, "y.pdf"), y);
    remove_copies(&[local_copy, cloud_copy]);
}

/// Syncs `host` into a conflict and resolves every field for the cloud
/// side; returns the recovery copies (LOCAL, CLOUD) it installed.
async fn resolve(host: &Host) -> [std::path::PathBuf; 2] {
    let (resolved, copies) = resolve_with(host, || {}).await;
    assert!(resolved.synced, "{}", resolved.message);
    copies
}

/// [`resolve`], running `before` just before the reviewed choices are
/// applied, and returning the resolution whether or not its follow-up sync
/// succeeded.
async fn resolve_with(
    host: &Host,
    before: impl FnOnce(),
) -> (engine::Resolved, [std::path::PathBuf; 2]) {
    let resolution = reviewed(host).await;
    before();
    let resolved = engine::resolve(host, None, resolution).await.unwrap();
    let copies = named_copies(host, &resolved.message);
    (resolved, copies)
}

/// The recovery copies (LOCAL, CLOUD) a resolution message names:
/// "Encrypted recovery copies: LOCAL (local), CLOUD (cloud)." They are in
/// `host`'s directory.
fn named_copies(host: &Host, message: &str) -> [std::path::PathBuf; 2] {
    let (_, copies) = message.split_once("copies: ").unwrap();
    let (local, rest) = copies.split_once(" (local), ").unwrap();
    let (cloud, _) = rest.split_once(" (cloud)").unwrap();
    [local, cloud].map(|name| host.directory().join(name))
}

/// Syncs `host` into a conflict, reviews it, and chooses the cloud side of
/// every differing field.
async fn reviewed(host: &Host) -> crate::cloud::Resolution {
    let error = engine::sync_checked(host, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.message.contains("conflict"), "{}", error.message);
    let review = engine::review(host, None).await.unwrap();
    let choices = review
        .items
        .iter()
        .flat_map(|item| {
            item.fields.iter().map(|field| crate::cloud::Choice {
                id: item.id,
                field: field.field.clone(),
                side: crate::cloud::Side::Remote,
            })
        })
        .collect();
    crate::cloud::Resolution {
        token: review.token,
        choices,
    }
}

/// The one recovery copy a credential notice lists ("- NAME (kind)"), in
/// `host`'s directory.
fn notice_copy(host: &Host, notice: &str) -> std::path::PathBuf {
    let names: Vec<_> = notice
        .lines()
        .filter_map(|line| line.strip_prefix("- ")?.split_once(" (").map(|(n, _)| n))
        .collect();
    assert_eq!(names.len(), 1, "{notice}");
    host.directory().join(names[0])
}

/// The credential notice of `host`'s next sync, whether it succeeds or not.
async fn next_notice(host: &Host) -> Option<String> {
    match engine::sync_checked(host, None, Bind::Existing).await {
        Ok(synced) => synced.notice,
        Err(error) => error.notice,
    }
}

/// Dismisses `notice` on `host`, as the person would.
fn dismiss(host: &Host, notice: &str) -> usize {
    let directory = host.directory();
    let guard = host.vault.lock().unwrap();
    crate::cloud::recovery::dismiss(&directory, &guard.0, &guard.1, Some(notice)).unwrap()
}

/// Whether `password` alone opens the encrypted file `copy`.
fn opens_with(copy: &std::path::Path, password: &PasswordType) -> bool {
    let mut credentials = VaultCredentials::from(password.clone());
    decrypt_file(&mut credentials, &std::fs::read(copy).unwrap()).is_ok()
}

/// The credential generation of `host`'s session.
fn generation(host: &Host) -> u64 {
    crate::encryption::key_block(&host.vault.lock().unwrap().1)
        .unwrap()
        .generation()
}

/// Rewraps `host`'s vault under `password` (the next generation, as
/// [`rekey`]), drawing salts until the new key block's digest is above
/// (`above`) or below `other`, so a test can pick who wins a tie.
fn rekey_ordered(host: &Host, password: &PasswordType, other: [u8; 32], above: bool) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    loop {
        let replacement =
            crate::encryption::rewrap(credentials, &VaultCredentials::from(password.clone()))
                .unwrap();
        let digest = crate::encryption::key_block(&replacement).unwrap().digest();
        if (digest > other) == above {
            vault.rekey_credentials(credentials, replacement).unwrap();
            return;
        }
    }
}

fn remove_copies(copies: &[std::path::PathBuf]) {
    for copy in copies {
        std::fs::remove_file(copy).unwrap();
        crate::cloud::remove_binding(copy).unwrap();
    }
}

/// Conflict review merges items field by field, but a credential cannot be
/// merged: the side that changed it since the last sync keeps it. A cloud
/// credential change survives B's merge (and the cloud recovery copy opens
/// with it); a change B made itself survives the next merge.
#[tokio::test(flavor = "multi_thread")]
async fn conflict_merges_keep_the_credential_change_of_the_side_that_made_it() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 2, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();

    // A changes credentials, then edits as a delta; B edits concurrently.
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&a, 1, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&b, 1, "From B");
    requests(&remote);
    let [local_copy, cloud_copy] = resolve(&b).await;
    assert_eq!(block(&b), block(&a), "the cloud credential change survives");
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
    let mut only_password = VaultCredentials::from(password.clone());
    let opened = decrypt_file(&mut only_password, &std::fs::read(&cloud_copy).unwrap());
    remove_copies(&[local_copy, cloud_copy]);
    assert!(
        opened.is_ok(),
        "the cloud recovery copy carries the cloud key block"
    );
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(block(&a), block(&b));

    // Now B changes credentials while A edits the same item.
    let own = PasswordType::Password("Harbor-Meadow-Violet-6158!".into());
    rekey(&b, &own);
    rename(&b, 3, "From B again");
    rename(&a, 3, "From A again");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    remove_copies(&resolve(&b).await);
    assert_ne!(block(&b), block(&a), "B kept its own credential change");
    assert_eq!(reopen(b_dir.path(), &b, &own), data(&b));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(block(&a), block(&b), "A adopted B's credential change");
}

/// The round-4 P1 sequence: B changes credentials while A edits, and B's
/// resolution keeps B's change; B's follow-up upload fails and A uploads
/// another edit. B's next resolution still keeps its own credentials, which
/// carry the higher generation, and A then adopts them.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_upload_after_a_resolution_never_loses_this_devices_credential_change() {
    let (a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();

    let own = PasswordType::Password("Harbor-Meadow-Violet-6158!".into());
    rekey(&b, &own);
    assert_eq!(generation(&b), generation(&a) + 1);
    rename(&a, 2, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let (resolved, copies) = resolve_with(&b, || remote.lock().unwrap().fail_uploads = 1).await;
    assert!(!resolved.synced, "the follow-up upload failed");
    remove_copies(&copies);
    let kept = block(&b);
    assert_ne!(kept, block(&a), "B kept its own credential change");

    rename(&a, 3, "From A again");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    remove_copies(&resolve(&b).await);
    assert_eq!(block(&b), kept, "B's newer generation wins again");
    assert_eq!(reopen(b_dir.path(), &b, &own), data(&b));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(block(&a), kept, "A adopts B's change");
    assert_eq!(data(&a), data(&b));
    assert_eq!(reopen(a_dir.path(), &a, &own), data(&a));
}

/// A credential change made before this device ever synchronized (a copy
/// with no sync base) is kept by its higher generation when it meets a
/// concurrent cloud edit: a missing base has no say in the credentials.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_change_before_any_sync_base_is_kept() {
    let (_a_dir, a, _remote) = connected(50).await;
    let (b_dir, b) = second_device(&a, &a.url);
    assert!(crate::cloud::read_base(&path(&b)).is_none(), "no sync base");
    let own = PasswordType::Password("Harbor-Meadow-Violet-6158!".into());
    rekey(&b, &own);
    rename(&a, 1, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let (resolved, copies) = resolve_with(&b, || {}).await;
    assert!(resolved.synced, "{}", resolved.message);
    let notice = resolved.notice.expect("the credentials differed");
    assert_eq!(notice_copy(&b, &notice), copies[1], "{notice}");
    remove_copies(&copies);
    assert_ne!(block(&b), block(&a), "B kept its own credential change");
    assert_eq!(reopen(b_dir.path(), &b, &own), data(&b));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(block(&a), block(&b), "A adopts B's change");
}

/// Two devices change credentials concurrently, to the same generation.
/// Whichever device resolves, both settle on the key block with the larger
/// digest, and the device whose change lost is told so and keeps its
/// credentials in a recovery copy: the resolving device's local copy, or,
/// when the other device loses, a copy that applying the winner writes
/// first.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_credential_changes_converge_and_keep_the_loser_in_a_recovery_copy() {
    for resolver_wins in [true, false] {
        let (a_dir, a, remote) = connected(50).await;
        let (b_dir, b) = second_device(&a, &a.url);
        rename(&a, 1, "Warm-up");
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        let from_a = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
        let from_b = PasswordType::Password("Harbor-Meadow-Violet-6158!".into());
        rekey(&a, &from_a);
        rekey_ordered(&b, &from_b, block(&a), resolver_wins);
        assert_eq!(generation(&a), generation(&b), "a concurrent change");
        engine::sync(&a, None, Bind::Existing).await.unwrap();

        let (resolved, copies) = resolve_with(&b, || {}).await;
        assert!(resolved.synced, "{}", resolved.message);
        let notice = resolved.notice.expect("a visible notice");
        assert!(resolved.message.contains(&notice));
        let [local_copy, cloud_copy] = copies.clone();
        if resolver_wins {
            assert_ne!(block(&b), block(&a), "B's change won the tie");
            assert_eq!(notice_copy(&b, &notice), cloud_copy);
            assert!(notice.contains("the cloud's vault before a conflict resolution"));
            assert!(opens_with(&cloud_copy, &from_a), "A's credentials open it");
            // A learns of it when it applies B's upload, which first saves
            // A's own state as a recovery copy.
            let synced = engine::sync_checked(&a, None, Bind::Existing)
                .await
                .unwrap();
            let notice = synced.notice.expect("A is told");
            assert!(notice.contains("before a sync applied another device's"));
            assert!(synced.message.contains(&notice));
            let copy = notice_copy(&a, &notice);
            assert!(opens_with(&copy, &from_a), "A's credentials open its copy");
            remove_copies(&[copy]);
        } else {
            assert_eq!(block(&b), block(&a), "A's change won the tie");
            assert_eq!(notice_copy(&b, &notice), local_copy);
            assert!(opens_with(&local_copy, &from_b), "B's credentials open it");
            let synced = engine::sync_checked(&a, None, Bind::Existing)
                .await
                .unwrap();
            assert_eq!(synced.notice, None, "nothing changed for A's credentials");
        }
        remove_copies(&copies);
        let winner = if resolver_wins { from_b } else { from_a };
        assert_eq!(block(&a), block(&b), "both devices converge");
        assert_eq!(data(&a), data(&b));
        assert_eq!(reopen(a_dir.path(), &a, &winner), data(&a));
        assert_eq!(reopen(b_dir.path(), &b, &winner), data(&b));
        // And stay converged: neither device has anything left to send.
        requests(&remote);
        engine::sync(&a, None, Bind::Existing).await.unwrap();
        engine::sync(&b, None, Bind::Existing).await.unwrap();
        let log = requests(&remote);
        assert!(
            log.len() == 2 && log.iter().all(|r| r.starts_with("GET if-none-match")),
            "{log:?}"
        );
    }
}

/// Two devices at the same generation with different credentials, A's key
/// block below B's: B wins the tie. A's change is uploaded, B resolves
/// against it (keeping its own credentials, so A must apply them next).
async fn tie_lost_by_a() -> (
    tempfile::TempDir,
    Host,
    tempfile::TempDir,
    Host,
    [PasswordType; 2],
) {
    let (a_dir, a, _remote) = connected(50).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let from_a = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    let from_b = PasswordType::Password("Harbor-Meadow-Violet-6158!".into());
    rekey(&a, &from_a);
    rekey_ordered(&b, &from_b, block(&a), true);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let (resolved, copies) = resolve_with(&b, || {}).await;
    assert!(resolved.synced, "{}", resolved.message);
    remove_copies(&copies);
    assert_ne!(block(&a), block(&b));
    (a_dir, a, b_dir, b, [from_a, from_b])
}

/// The round-5 P1: applying the winning cloud copy commits, then the
/// directory sync that confirms it fails. The cloud credentials are active,
/// so the recovery copy holding this device's credentials stays, and the
/// error reply carries the notice that lists it. Every later reply repeats
/// it until the copy is gone.
#[tokio::test(flavor = "multi_thread")]
async fn an_unconfirmed_apply_keeps_the_losing_credentials_and_reports_them() {
    let (_a_dir, a, _b_dir, b, [from_a, from_b]) = tie_lost_by_a().await;
    let error = {
        let _fault = persistence::write_fault_guard(2);
        engine::sync_checked(&a, None, Bind::Existing)
            .await
            .unwrap_err()
    };
    assert!(
        error.message.contains("durability could not be confirmed"),
        "{}",
        error.message
    );
    assert_eq!(block(&a), block(&b), "the cloud credentials are active");
    let notice = error.notice.expect("the error reports the copy");
    let copy = notice_copy(&a, &notice);
    assert!(opens_with(&copy, &from_a), "A's credentials open the copy");
    assert!(!opens_with(&copy, &from_b));
    assert_eq!(
        next_notice(&a).await,
        Some(notice),
        "shown until it is gone"
    );
    remove_copies(&[copy]);
    let synced = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap();
    assert_eq!(synced.notice, None, "gone with its copy");
    assert_eq!(data(&a), data(&b));
}

/// Round-9 P2: an apply that has to keep this device's credentials fails
/// before it changes anything, again and again (here the vault exceeds the
/// size limit; a rolled-back or unreadable cloud chain fails the same way). Every
/// retry of the unchanged vault reuses the one copy the first attempt made,
/// without rewriting it, and every error names it. Round 10: a copy is
/// reused only while it is still exactly this vault; one rekeyed, damaged or
/// partly deleted since is left alone and a fresh one is made, up to a
/// bound. Once the apply succeeds, the copy is announced as before.
#[tokio::test(flavor = "multi_thread")]
async fn a_failing_apply_keeps_one_recovery_copy_and_names_it() {
    let (_a_dir, a, _b_dir, b, [from_a, _]) = tie_lost_by_a().await;
    let kept = || -> Vec<std::path::PathBuf> {
        let mut copies: Vec<_> = std::fs::read_dir(a.directory())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with("recovery-credentials-") && name.ends_with(".enc")
            })
            .collect();
        copies.sort();
        copies
    };
    let failing_sync = || async {
        let _limit = persistence::vault_limit_guard(1);
        engine::sync_checked(&a, None, Bind::Existing)
            .await
            .unwrap_err()
    };
    let local = block(&a);
    let mut first = None;
    for attempt in 0..3 {
        let error = failing_sync().await;
        assert!(
            error.message.contains("encrypted-file limit"),
            "attempt {attempt}: {}",
            error.message
        );
        assert_eq!(error.notice, None, "nothing was replaced");
        assert_eq!(block(&a), local, "the apply did not commit");
        let copies = kept();
        assert_eq!(copies.len(), 1, "attempt {attempt}: {copies:?}");
        let copy = &copies[0];
        let name = copy.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            error.message.contains(&format!("recovery copy {name}")),
            "{}",
            error.message
        );
        let written = (
            std::fs::metadata(copy).unwrap().modified().unwrap(),
            std::fs::metadata(crate::cloud::binding_path(copy))
                .unwrap()
                .modified()
                .unwrap(),
        );
        match &first {
            None => first = Some((copy.clone(), written)),
            Some(first) => assert_eq!(first, &(copy.clone(), written), "reused, not rewritten"),
        }
    }
    let (first, _) = first.unwrap();
    assert!(opens_with(&first, &from_a));
    let directory = a.directory();
    let name_of = |copy: &std::path::Path| copy.file_name().unwrap().to_string_lossy().into_owned();
    let opens = |copy: &std::path::Path, password: &PasswordType| {
        let mut credentials = VaultCredentials::from(password.clone());
        persistence::lookup_vault_in(&directory, &mut credentials, Some(&name_of(copy)))
            .is_ok_and(|found| found.is_some())
    };
    // Each failing retry must keep the vault in a copy it can rely on, and
    // name that copy; it returns the copy that is new this time.
    let retry_adds_a_copy = |before: Vec<std::path::PathBuf>| {
        let (failing_sync, kept, from_a, name_of) = (&failing_sync, &kept, &from_a, &name_of);
        async move {
            let error = failing_sync().await;
            let after = kept();
            assert_eq!(after.len(), before.len() + 1, "{after:?}");
            let added = after
                .into_iter()
                .find(|copy| !before.contains(copy))
                .unwrap();
            assert!(
                error
                    .message
                    .contains(&format!("recovery copy {}", name_of(&added))),
                "{}",
                error.message
            );
            assert!(opens_with(&added, from_a), "a fresh copy of this vault");
            added
        }
    };

    // Round-10 P1: the person unlocks the copy and changes its password. It
    // no longer opens with this vault's credentials, so it is left as it is
    // and the retry keeps the vault in a fresh copy.
    let rekeyed_to = PasswordType::Password("Copper-Thistle-Lagoon-4471!".into());
    {
        let mut credentials = VaultCredentials::from(from_a.clone());
        let (_, mut copy) =
            persistence::lookup_vault_in(&directory, &mut credentials, Some(&name_of(&first)))
                .unwrap()
                .expect("the copy opens with this vault's credentials");
        copy.rekey(&mut credentials, rekeyed_to.clone()).unwrap();
    }
    let second = retry_adds_a_copy(kept()).await;
    assert!(opens(&first, &rekeyed_to), "the rekeyed copy is untouched");
    assert!(!opens(&first, &from_a));

    // A damaged copy fails verification and is left as it is.
    let mut damaged = std::fs::read(&second).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(&second, &damaged).unwrap();
    let third = retry_adds_a_copy(kept()).await;
    assert_eq!(std::fs::read(&second).unwrap(), damaged);

    // So is a copy whose deletion stopped after its checkpoint went.
    crate::cloud::remove_binding(&third).unwrap();
    let fourth = retry_adds_a_copy(kept()).await;
    let error = failing_sync().await;
    assert!(
        error
            .message
            .contains(&format!("recovery copy {}", name_of(&fourth))),
        "an intact copy is reused: {}",
        error.message
    );

    // Growth is bounded: with every name taken by a copy it cannot rely on,
    // the apply is refused before it changes anything.
    crate::cloud::remove_binding(&fourth).unwrap();
    let error = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(
        error.message.contains("earlier copies were changed"),
        "{}",
        error.message
    );
    assert_eq!(block(&a), local, "refused before the apply");
    assert_eq!(kept().len(), 4);

    // A copy whose checkpoint cannot be removed keeps its storage: the
    // deletion stops there, and the copy still opens.
    let blocked = crate::cloud::binding_path(&first);
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir_all(blocked.join("in-use")).unwrap();
    let delete = || {
        let guard = a.vault.lock().unwrap();
        persistence::delete_recovery_copies(&directory, &guard.0)
    };
    assert!(delete().is_err());
    assert!(
        directory
            .join(format!("{}.storage", name_of(&first)))
            .is_dir(),
        "storage kept"
    );
    std::fs::remove_dir_all(&blocked).unwrap();
    assert!(opens(&first, &rekeyed_to), "still usable");
    assert_eq!(delete().unwrap(), 1, "the rest went on the first attempt");
    assert!(kept().is_empty());

    // The next apply succeeds: a fresh copy, under the first name, is
    // announced because the vault now opens with the other credentials.
    let synced = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap();
    assert_eq!(kept(), vec![first.clone()]);
    let notice = synced.notice.expect("the copy is announced");
    assert_eq!(notice_copy(&a, &notice), first);
    assert!(opens_with(&first, &from_a));
    assert_eq!(block(&a), block(&b));
    assert_eq!(data(&a), data(&b));
    remove_copies(&[first]);
}

/// The round-5 P2 and round-6 P2s: the vault adopts the other device's
/// credentials, then its checkpoint cannot be written. The error reply
/// lists the recovery copy; when that reply is lost (a crash or a dropped
/// connection), the next one lists it again, because the notice is
/// computed from the copy. It stays until the person dismisses it; a
/// dismissal persists, and a lost one only shows it again. A resolution
/// whose checkpoint fails reports its copy the same way.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_checkpoint_after_adopting_credentials_still_delivers_the_notice() {
    let (_a_dir, a, _b_dir, b, [from_a, _]) = tie_lost_by_a().await;
    crate::cloud::test_faults::fail_binding_saves(&path(&a), 1);
    let error = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.message.contains("injected"), "{}", error.message);
    assert_eq!(block(&a), block(&b), "the credentials were adopted");
    let notice = error.notice.expect("the failure carries the notice");
    let copy = notice_copy(&a, &notice);
    assert!(opens_with(&copy, &from_a));
    // That reply is lost; the next one, a success, shows the notice again.
    let synced = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap();
    assert_eq!(synced.notice.as_deref(), Some(notice.as_str()));
    assert!(synced.message.contains(&notice));
    assert_eq!(data(&a), data(&b), "the retry converges");
    assert_eq!(dismiss(&a, &notice), 1);
    assert_eq!(next_notice(&a).await, None, "dismissed");
    assert_eq!(next_notice(&a).await, None, "the dismissal persists");
    assert!(copy.exists(), "dismissing keeps the copy");
    std::fs::remove_file(path(&a).with_extension("sync-dismissed")).unwrap();
    assert_eq!(next_notice(&a).await, Some(notice), "a lost dismissal");
    remove_copies(&[copy]);

    // A resolution that changes this device's credentials, then fails to
    // save its checkpoint, reports the change in its error.
    let (_c_dir, c) = second_device(&a, &a.url);
    let from_c = PasswordType::Password("Granite-Willow-Ember-3816!".into());
    let from_a2 = PasswordType::Password("Tundra-Saffron-Pillar-5027!".into());
    rekey(&a, &from_a2);
    rekey_ordered(&c, &from_c, block(&a), false);
    rename(&a, 2, "From A");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    rename(&c, 2, "From C");
    let resolution = reviewed(&c).await;
    crate::cloud::test_faults::fail_binding_saves(&path(&c), 1);
    let error = engine::resolve(&c, None, resolution).await.unwrap_err();
    assert!(error.message.contains("injected"), "{}", error.message);
    assert_eq!(block(&c), block(&a), "A's credentials won and are active");
    let notice = error.notice.expect("the resolution's notice");
    let copies = named_copies(&c, &error.message);
    assert_eq!(notice_copy(&c, &notice), copies[0], "{notice}");
    assert!(
        opens_with(&copies[0], &from_c),
        "C's credentials open its copy"
    );
    assert_eq!(next_notice(&c).await, Some(notice), "until dismissed");
    remove_copies(&copies);
}

/// The copy an apply makes before replacing this device's credentials is
/// a leftover when the apply never committed, or the process died before
/// it. It has this vault's credentials, so it is not announced, and it is
/// never removed automatically (round 8: another session may be editing
/// it): it survives syncs, stays listed among the recovery copies, and goes
/// only when the person deletes them. A same-credential copy is announced
/// once the vault's credentials change.
#[tokio::test(flavor = "multi_thread")]
async fn a_leftover_apply_copy_is_kept_unannounced_until_deleted() {
    let (_a_dir, a, _remote) = connected(5).await;
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let install = |prefix: &str| {
        let name = crate::cloud::install_download(
            &a.directory(),
            &format!("{prefix}{id}-"),
            &a.url,
            &id,
            None,
            snapshot(&a),
            true,
        )
        .unwrap();
        a.directory().join(name)
    };
    let leftover = install("recovery-credentials-");
    let resolution = install("recovery-local-");
    assert_eq!(next_notice(&a).await, None, "same credentials");
    rename(&a, 1, "Edited after the crash");
    assert_eq!(next_notice(&a).await, None);
    assert!(
        leftover.exists() && resolution.exists(),
        "both survive syncs"
    );
    let directory = a.directory();
    let listed = |a: &Host| {
        let guard = a.vault.lock().unwrap();
        persistence::recovery_copies(&directory, &guard.0).unwrap()
    };
    assert_eq!(listed(&a).len(), 2, "both are listed");
    let deleted = {
        let guard = a.vault.lock().unwrap();
        persistence::delete_recovery_copies(&directory, &guard.0).unwrap()
    };
    assert_eq!(deleted, 2, "the person's deletion removes them");
    assert!(!leftover.exists() && !resolution.exists());
    assert!(crate::cloud::binding(&leftover).unwrap().is_none());
    assert!(listed(&a).is_empty());
    // Once the vault's credentials change, a same-credential copy is announced.
    let kept = install("recovery-credentials-");
    rekey(
        &a,
        &PasswordType::Password("Cedar-Lantern-Quartz-9274!".into()),
    );
    let notice = next_notice(&a).await.expect("now it opens with other ones");
    assert_eq!(notice_copy(&a, &notice), kept);
    remove_copies(&[kept]);
}

/// Round-7 P1: the copy a crash before an apply left behind has this
/// vault's credentials, so the person can unlock it and edit it. Matching
/// credentials do not make it redundant: the next sync of the original
/// keeps the copy and its edits.
#[tokio::test(flavor = "multi_thread")]
async fn an_edited_leftover_apply_copy_survives_the_next_sync() {
    let (a_dir, a, _remote) = connected(5).await;
    let id = hex::encode(a.vault.lock().unwrap().0.vault_id());
    let name = crate::cloud::install_download(
        &a.directory(),
        &format!("recovery-credentials-{id}-"),
        &a.url,
        &id,
        None,
        snapshot(&a),
        true,
    )
    .unwrap();
    let mut credentials = a.vault.lock().unwrap().1.clone();
    let open = |credentials: &mut VaultCredentials| {
        persistence::lookup_vault_in(a_dir.path(), credentials, Some(&name))
            .unwrap()
            .expect("the copy opens with this vault's credentials")
            .1
    };
    let mut copy = open(&mut credentials);
    copy.update_entry_with_limit(
        crate::types::EntryUpdate {
            target: Target::Id(1),
            update: crate::types::EntryChanges {
                name: Some("Only in the copy".into()),
                ..Default::default()
            },
            password: None,
        },
        &mut credentials,
        0,
    )
    .unwrap();
    drop(copy);
    assert_eq!(next_notice(&a).await, None, "same credentials: no notice");
    let copy = open(&mut credentials);
    assert!(
        copy.active_entries().any(|e| e.name == "Only in the copy"),
        "the copy and its edits survive"
    );
}

/// A server that serves a genuine copy written under an older credential
/// generation, even one with a newer revision (C never saw A's change and
/// edited on), cannot bring that credential back: applying the copy is
/// refused, and a merge with it keeps the newer generation.
#[tokio::test(flavor = "multi_thread")]
async fn a_copy_under_an_older_credential_generation_is_never_adopted() {
    let (_a_dir, a, remote) = connected(50).await;
    let (_c_dir, c) = second_device(&a, &a.url);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&c, 1, "From C");
    rename(&c, 2, "From C again");
    assert!(data(&c).revision > data(&b).revision);
    assert!(generation(&c) < generation(&b));
    crate::vault::sync::engine_tests::publish(&remote, snapshot(&c));

    let before = (data(&b), block(&b));
    let error = engine::sync(&b, None, Bind::Existing).await.unwrap_err();
    assert!(error.starts_with(sync::OLDER_CREDENTIALS), "{error}");
    assert_eq!((data(&b), block(&b)), before, "local vault preserved");

    rename(&b, 3, "From B");
    let (resolved, copies) = resolve_with(&b, || {}).await;
    assert!(resolved.synced, "{}", resolved.message);
    let notice = resolved.notice.expect("the cloud copy's older credentials");
    assert_eq!(notice_copy(&b, &notice), copies[1], "{notice}");
    remove_copies(&copies);
    assert_eq!(block(&b), block(&a), "the newer generation is kept");
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
    let uploaded = remote.lock().unwrap().bytes.clone();
    assert_eq!(
        crate::encryption::file_key_block(&uploaded).map(|k| k.digest()),
        Some(block(&a)),
        "the merged upload carries the newer generation"
    );
}

/// A server that withholds A's credential change only delays it: B keeps
/// merging on the older generation meanwhile, and adopts A's change once the
/// server serves it again, with a notice and B's previous state kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_credential_change_is_adopted_once_released() {
    let (_a_dir, a, remote) = connected(50).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let withheld = snapshot(&a);
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    let released = remote.lock().unwrap().bytes.clone();

    // The server withholds the change and serves the earlier copy.
    crate::vault::sync::engine_tests::publish(&remote, withheld);
    rename(&b, 2, "From B");
    let (resolved, copies) = resolve_with(&b, || {}).await;
    assert!(
        resolved.synced && resolved.notice.is_none(),
        "{}",
        resolved.message
    );
    remove_copies(&copies);
    assert_ne!(block(&b), block(&a), "B has not seen the change");

    // Released: B adopts it, by its higher generation.
    crate::vault::sync::engine_tests::publish(&remote, released);
    rename(&b, 3, "From B again");
    let (resolved, copies) = resolve_with(&b, || {}).await;
    assert!(resolved.synced, "{}", resolved.message);
    let notice = resolved.notice.expect("B is told");
    assert_eq!(notice_copy(&b, &notice), copies[0], "{notice}");
    remove_copies(&copies);
    assert_eq!(block(&b), block(&a));
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&a), data(&b));
    assert_eq!(block(&a), block(&b));
}

/// An upload that completes after the session changed credentials (here a
/// rewrap while the upload was in flight) keeps no base, because the session
/// no longer holds the key block it uploaded: the next upload is a full
/// snapshot that carries the new key block, which the other device then
/// adopts.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_finishing_after_a_credential_change_forces_a_full_snapshot_next() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Before");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    requests(&remote);

    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    remote.lock().unwrap().hold = Some((arrived, released));
    rename(&a, 2, "In flight");
    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    let (synced, ()) = tokio::join!(engine::sync(&a, None, Bind::Existing), async {
        tokio::task::spawn_blocking(move || arrival.recv().unwrap())
            .await
            .unwrap();
        rekey(&a, &password);
        release.send(()).unwrap();
    });
    synced.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    assert!(
        crate::cloud::read_base(&path(&a)).is_none(),
        "no base: the session holds another key block than the one uploaded"
    );

    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(3))]);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(block(&b), block(&a));
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&a));
}

/// A server restored to an older snapshot cannot bring back the credential
/// it carried: after P0 -> P1 synchronized, a merge against the rolled-back
/// P0 copy keeps P1, because the cloud copy is not newer than this device's
/// authenticated synchronized revision.
#[tokio::test(flavor = "multi_thread")]
async fn a_merge_never_adopts_a_rolled_back_cloud_credential() {
    let (_a_dir, a, remote) = connected(100).await;
    let (b_dir, b) = second_device(&a, &a.url);
    rename(&a, 1, "Warm-up");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    let old = snapshot(&a);
    let old_block = block(&a);

    let password = PasswordType::Password("Cedar-Lantern-Quartz-9274!".into());
    rekey(&a, &password);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(block(&b), block(&a));

    // The server is restored to the P0 snapshot; B then edits.
    crate::vault::sync::engine_tests::publish(&remote, old);
    rename(&b, 2, "From B");
    remove_copies(&resolve(&b).await);
    assert_ne!(
        block(&b),
        old_block,
        "the rolled-back credential is ignored"
    );
    assert_eq!(block(&b), block(&a));
    assert_eq!(reopen(b_dir.path(), &b, &password), data(&b));
    let uploaded = remote.lock().unwrap().bytes.clone();
    assert_eq!(
        crate::encryption::file_key_block(&uploaded).map(|k| k.digest()),
        Some(block(&a)),
        "the merged upload carries P1"
    );
}

/// A write key the server refuses on the version this device synchronized
/// is a stuck error, not a retry loop; the local vault is preserved.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_write_key_is_reported_and_retried_only_after_a_change() {
    let (_a_dir, a, remote) = connected(40).await;
    remote.lock().unwrap().write_key = Some("00".repeat(32));
    rename(&a, 2, "Refused");
    let before = data(&a);
    requests(&remote);
    let error = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap_err();
    assert_eq!(error.message, crate::cloud::WRITE_REFUSED);
    assert!(error.stuck.is_some());
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(1)), "HEAD".to_owned()]
    );
    assert_eq!(data(&a), before);
}

const ROTATION_PASSWORD: &str = "Cedar-Lantern-Quartz-9274!";

/// Device A on a password (rotation needs the vault's own credential),
/// synchronized once more so the cloud holds that key block.
async fn rotatable(count: usize) -> (tempfile::TempDir, Host, Arc<Mutex<Remote>>) {
    let (directory, a, remote) = connected(count).await;
    rekey(&a, &PasswordType::Password(ROTATION_PASSWORD.into()));
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    requests(&remote);
    (directory, a, remote)
}

fn rotate_session(vault: &mut Vault, credentials: &mut VaultCredentials) {
    vault
        .rotate_data_key(
            credentials,
            &PasswordType::Password(ROTATION_PASSWORD.into()),
        )
        .unwrap();
}

fn rotate(host: &Host) {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    rotate_session(vault, credentials);
}

/// The write key the server holds, as its header value.
fn installed(remote: &Mutex<Remote>) -> Option<String> {
    remote.lock().unwrap().write_key.clone()
}

/// The session's own write key, as a header value.
fn own_write_key(host: &Host) -> String {
    let guard = host.vault.lock().unwrap();
    hex::encode(*write_key(&guard.1, &guard.0.data.vault_id).unwrap())
}

/// Earlier write keys the vault keeps.
fn kept_write_keys(host: &Host) -> usize {
    host.vault
        .lock()
        .unwrap()
        .0
        .store
        .write_keys()
        .unwrap()
        .len()
}

/// The cloud snapshot's key block.
fn cloud_block(remote: &Mutex<Remote>) -> [u8; 32] {
    crate::encryption::file_key_block(&remote.lock().unwrap().bytes)
        .unwrap()
        .digest()
}

/// Review finding 1: the vault's credentials change between reading the
/// snapshot and preparing its upload. The upload never pairs one data key's
/// snapshot with another's write keys: the sync starts over, and uploads
/// the new snapshot with the key the server holds plus its replacement.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_never_pairs_a_snapshot_with_another_data_keys_write_keys() {
    let (_a_dir, a, remote) = rotatable(30).await;
    let old = installed(&remote);
    rename(&a, 2, "Read before the rotation");
    before_next_session(rotate_session);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_eq!(
        cloud_block(&remote),
        block(&a),
        "the new data key's snapshot"
    );
    assert_ne!(installed(&remote), old);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    rename(&a, 3, "Deltas resume");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(3))]
    );
}

/// Review finding 2: K0 -> K1, then K1 -> K2 while K1's upload is in flight.
/// K1's acknowledgement names the key the server now holds (K1's), which the
/// vault keeps, so the next upload proves it and installs K2's; afterwards
/// the vault keeps no earlier write key.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_during_another_rotations_upload_keeps_the_installed_key() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Under K1");
    let k1 = own_write_key(&a);
    let (arrived, arrival) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel();
    remote.lock().unwrap().hold = Some((arrived, released));
    let (synced, ()) = tokio::join!(engine::sync(&a, None, Bind::Existing), async {
        tokio::task::spawn_blocking(move || arrival.recv().unwrap())
            .await
            .unwrap();
        rotate(&a);
        release.send(()).unwrap();
    });
    synced.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_eq!(installed(&remote), Some(k1));
    assert_eq!(kept_write_keys(&a), 2, "K1's and K0's");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT if-match {}", tag(3))],
        "one upload: K1's key authorizes K2's"
    );
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    // The next commit drops the keys the server no longer holds.
    rename(&a, 3, "Under K2");
    assert_eq!(kept_write_keys(&a), 0);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(4))]
    );
}

/// Review finding 3: a rotation's snapshot commits but its reply is lost.
/// The retry finds the cloud head is the upload this device recorded as
/// pending, so it is this device's own commit: the checkpoint and the
/// installed key move to it without a comparison, and the next edit goes
/// up under the new key at once (as a snapshot: the lost reply left no
/// delta base).
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_whose_reply_was_lost_recovers_the_installed_key() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Rotated");
    remote.lock().unwrap().drop_replies = 1;
    assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT if-match {}", tag(2)),
            "GET".to_owned(),
            format!("GET if-none-match {}", tag(3))
        ],
        "the retry recognizes its own upload"
    );
    rename(&a, 3, "After the lost reply");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(3))]);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    assert_eq!(
        data(&a).items[&ItemId(3)].entry.name,
        "After the lost reply"
    );
}

/// Review finding 4: the device stops right after a rotation, without its
/// sync base (it could not be written, or the process ended). The vault
/// reopened from disk still holds the write key the server expects, so
/// its next upload installs the new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_interrupted_before_any_sync_state_is_written_still_uploads() {
    let (a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Rotated, then stopped");
    let file = path(&a);
    let filename = a.vault.lock().unwrap().0.metadata.filename.clone();
    let _ = std::fs::remove_file(crate::cloud::base_path(&file));
    let url = a.url.clone();
    drop(a);
    let mut credentials = VaultCredentials::from(PasswordType::Password(ROTATION_PASSWORD.into()));
    let (_, vault) = persistence::lookup_vault_in(a_dir.path(), &mut credentials, Some(&filename))
        .unwrap()
        .unwrap();
    let a = Host {
        url,
        vault: Mutex::new((vault, credentials)),
    };
    let old = installed(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_ne!(installed(&remote), old);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
}

/// The vault behind `host` rotates its data key, or reports why not.
fn try_rotate(host: &Host) -> Result<(), VaultError> {
    let mut guard = host.vault.lock().unwrap();
    let (vault, credentials) = &mut *guard;
    vault.rotate_data_key(
        credentials,
        &PasswordType::Password(ROTATION_PASSWORD.into()),
    )
}

/// `host`'s vault opened again from disk (a lock and unlock).
fn reopened(directory: &std::path::Path, host: Host) -> Host {
    let filename = host.vault.lock().unwrap().0.metadata.filename.clone();
    let url = host.url.clone();
    drop(host);
    let mut credentials = VaultCredentials::from(PasswordType::Password(ROTATION_PASSWORD.into()));
    let (_, vault) = persistence::lookup_vault_in(directory, &mut credentials, Some(&filename))
        .unwrap()
        .unwrap();
    Host {
        url,
        vault: Mutex::new((vault, credentials)),
    }
}

/// The pending uploads `host`'s checkpoint records.
fn pending(host: &Host) -> usize {
    crate::cloud::binding(&path(host))
        .unwrap()
        .unwrap()
        .pending
        .len()
}

/// Round 2, finding 1: rotations while the server is unreachable never
/// drop the write key it holds. Past the history's bound (16) another
/// rotation is refused until a sync proves the oldest kept key and
/// installs the newest; then rotating works again, also in a session
/// opened after that sync (round 3, finding 3: the confirmation comes from
/// the durable checkpoint).
#[tokio::test(flavor = "multi_thread")]
async fn offline_rotations_never_drop_the_key_the_server_holds() {
    let (a_dir, a, remote) = rotatable(3).await;
    let held = installed(&remote);
    for _ in 0..16 {
        try_rotate(&a).unwrap();
    }
    assert_eq!(kept_write_keys(&a), 16);
    let refused = try_rotate(&a).unwrap_err();
    assert!(
        matches!(&refused, VaultError::Conflict(message) if message.contains("before rotating again")),
        "{refused:?}"
    );
    assert_eq!(kept_write_keys(&a), 16, "the refusal changed nothing");
    assert_eq!(installed(&remote), held);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    let a = reopened(a_dir.path(), a);
    assert_eq!(kept_write_keys(&a), 16, "nothing pruned yet");
    try_rotate(&a).unwrap();
    assert_eq!(kept_write_keys(&a), 1, "only the key the server holds");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(3))]);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
}

/// Round 2, finding 2: K0 -> K1, K1's snapshot commits but its reply is
/// lost, then K1 -> K2 before the next sync. The retry (authorized by K0's
/// key, which the server no longer holds) gets 412; the cloud head is the
/// pending K1 upload, so it is this device's own commit and K2's snapshot
/// goes on top of it, authorized by K1's kept key. No download of K1's
/// snapshot and no conflict.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_rotation_reply_followed_by_another_rotation_recovers() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Under K1");
    remote.lock().unwrap().drop_replies = 1;
    assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    let k1 = own_write_key(&a);
    assert_eq!(installed(&remote), Some(k1.clone()));
    rotate(&a);
    rename(&a, 3, "Under K2");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT if-match {}", tag(2)),
            "GET".to_owned(),
            format!("PUT if-match {}", tag(3))
        ]
    );
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    assert_eq!(cloud_block(&remote), block(&a));
    rename(&a, 4, "Deltas resume");
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(4))]
    );
}

/// Round 2, finding 2, variant: as above, but another device (holding K1)
/// wrote after K1's upload. The cloud head is not this device's pending
/// upload, so it is a concurrent change: a conflict, never an overwrite.
/// K2's session cannot open K1's copy, so the review asks for a comparison
/// copy (unlocked with the password, which a rotation keeps) and both
/// copies stay as they are.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_rotation_reply_never_overwrites_a_later_cloud_change() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Under K1");
    remote.lock().unwrap().drop_replies = 1;
    assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    let k1 = a.vault.lock().unwrap().1.clone();
    let mut other = data(&a);
    other.revision += 1;
    other.items.get_mut(&ItemId(5)).unwrap().entry.name = "From the other device".into();
    let cloud = crate::vault::sync::engine_tests::encrypt(&other, &k1);
    crate::vault::sync::engine_tests::publish(&remote, cloud.clone());
    rotate(&a);
    rename(&a, 3, "Under K2");
    requests(&remote);
    let error = engine::sync_checked(&a, None, Bind::Existing)
        .await
        .unwrap_err();
    assert!(error.message.contains("conflict"), "{}", error.message);
    assert_eq!(
        requests(&remote),
        [format!("PUT if-match {}", tag(2)), "GET".to_owned()]
    );
    assert_eq!(remote.lock().unwrap().version, 4);
    assert_eq!(
        remote.lock().unwrap().bytes,
        cloud,
        "the cloud is untouched"
    );
    let review = engine::review(&a, None).await.unwrap_err();
    assert!(review.contains("comparison copy"), "{review}");
    assert_eq!(
        remote.lock().unwrap().bytes,
        cloud,
        "the cloud is untouched"
    );
    assert_eq!(data(&a).items[&ItemId(3)].entry.name, "Under K2");
}

/// Round 2, finding 5: a server whose attachment storage for this vault is
/// full refuses the blob with 409. The change goes up as one conditional
/// full snapshot (attachments inline) instead of trapping sync, and the
/// deltas after it are small again.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_attachment_store_falls_back_to_a_full_snapshot() {
    let (_a_dir, a, remote) = connected(20).await;
    let content = Zeroizing::new((0..300_000u32).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    {
        let mut guard = a.vault.lock().unwrap();
        let (vault, credentials) = &mut *guard;
        vault
            .add_attachment(&Target::Id(4), "scan.pdf", content.clone(), credentials)
            .unwrap();
    }
    remote.lock().unwrap().blobs_full = true;
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT delta if-match {}", tag(1)),
            "PUT blob".to_owned(),
            "HEAD".to_owned(),
            format!("PUT if-match {}", tag(1)),
        ]
    );
    assert!(remote.lock().unwrap().blobs.is_empty());
    let (b_dir, b) = second_device(&a, &a.url);
    engine::sync(&b, None, Bind::Existing).await.unwrap();
    assert_eq!(data(&b), data(&a));
    assert_eq!(
        *b.vault
            .lock()
            .unwrap()
            .0
            .attachment_data(&Target::Id(4), "scan.pdf")
            .unwrap(),
        *content
    );
    rename(&a, 2, "Small again");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [format!("PUT delta if-match {}", tag(2))]
    );
    drop(b_dir);
}

/// Round 3, finding 1: K1's upload commits but its reply is lost, the
/// device rotates to K2, and then more edits than the pending list holds
/// each get 412 and a failed download. Those replies settle their own
/// attempts; K1's lost one stays pending, so once a download succeeds it is
/// recognized instead of becoming a conflict K2 cannot open.
#[tokio::test(flavor = "multi_thread")]
async fn settled_attempts_never_push_out_a_lost_upload() {
    let (_a_dir, a, remote) = rotatable(30).await;
    rotate(&a);
    rename(&a, 2, "Under K1");
    remote.lock().unwrap().drop_replies = 1;
    assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    rotate(&a);
    for edit in 0..10 {
        rename(&a, 3, &format!("Edit {edit}"));
        remote.lock().unwrap().fail_downloads = 1;
        requests(&remote);
        assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
        assert_eq!(
            requests(&remote),
            [format!("PUT if-match {}", tag(2)), "GET".to_owned()]
        );
        assert_eq!(pending(&a), 1, "only K1's lost upload");
    }
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        [
            format!("PUT if-match {}", tag(2)),
            "GET".to_owned(),
            format!("PUT if-match {}", tag(3))
        ]
    );
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    assert_eq!(cloud_block(&remote), block(&a));
    assert_eq!(pending(&a), 0);
}

/// Round 3, finding 1: attempts without a reply are never dropped to make
/// room. With the pending list full, the next sync first downloads to see
/// whether one of them is the cloud head: here the last one (its reply was
/// lost) is, so it is adopted, not uploaded again or compared.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_pending_list_is_reconciled_before_another_upload() {
    let (_a_dir, a, remote) = connected(30).await;
    for edit in 0..crate::cloud::MAX_PENDING {
        rename(&a, 2, &format!("Unanswered {edit}"));
        let last = edit + 1 == crate::cloud::MAX_PENDING;
        {
            let mut server = remote.lock().unwrap();
            if last {
                server.drop_replies = 1;
            } else {
                server.fail_uploads = 1;
            }
        }
        assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    }
    assert_eq!(pending(&a), crate::cloud::MAX_PENDING);
    requests(&remote);
    assert_eq!(
        engine::sync(&a, None, Bind::Existing).await.unwrap(),
        "Vault is up to date"
    );
    assert_eq!(
        requests(&remote),
        ["GET".to_owned(), format!("GET if-none-match {}", tag(2))]
    );
    assert_eq!(pending(&a), 0);
    // None of them the head: all settled, and the upload goes ahead (a
    // snapshot: the adopted upload's lost reply left no delta base).
    for edit in 0..crate::cloud::MAX_PENDING {
        rename(&a, 3, &format!("Refused {edit}"));
        remote.lock().unwrap().fail_uploads = 1;
        assert!(engine::sync(&a, None, Bind::Existing).await.is_err());
    }
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        ["GET".to_owned(), format!("PUT if-match {}", tag(2))]
    );
    assert_eq!(pending(&a), 0);
}

/// Round 3, finding 2: a checkpoint that cannot be read is not "no sync
/// server". The rotation is refused, keeping every key the server may
/// hold, and works once the checkpoint is repaired.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_checkpoint_refuses_a_rotation_instead_of_dropping_keys() {
    let (_a_dir, a, remote) = rotatable(3).await;
    rotate(&a);
    assert_eq!(kept_write_keys(&a), 1);
    let checkpoint = path(&a).with_extension("sync.json");
    let saved = std::fs::read(&checkpoint).unwrap();
    std::fs::write(&checkpoint, b"{ not a checkpoint").unwrap();
    let refused = try_rotate(&a).unwrap_err();
    assert!(
        matches!(&refused, VaultError::Conflict(message) if message.contains("sync checkpoint")),
        "{refused:?}"
    );
    assert_eq!(kept_write_keys(&a), 1);
    std::fs::write(&checkpoint, saved).unwrap();
    try_rotate(&a).unwrap();
    assert_eq!(kept_write_keys(&a), 2, "the server's key and K1's");
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(requests(&remote), [format!("PUT if-match {}", tag(2))]);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
}

/// Round 4: a vault's creation commits only after its client gave up (the
/// reply never came), as the 8th unanswered attempt, and the device then
/// rotates. The full list is reconciled by a full download, which the
/// server answers only once that commit ended (the fence, sync-server
/// fence_test.go): it shows the creation, which is adopted, and the
/// rotation's snapshot goes on top of it with the creation's key.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_creation_is_adopted_by_the_reconciliation_after_a_rotation() {
    let vault = Vault::from_entries(entries(30), None);
    let (_directory, vault, credentials) = crate::vault::test::persist_fixture(vault, "a.enc");
    let remote = Arc::new(Mutex::new(Remote::default()));
    let a = Host {
        url: serve(remote.clone()),
        vault: Mutex::new((vault, credentials)),
    };
    rekey(&a, &PasswordType::Password(ROTATION_PASSWORD.into()));
    for attempt in 0..crate::cloud::MAX_PENDING {
        rename(&a, 2, &format!("Unanswered creation {attempt}"));
        {
            let mut server = remote.lock().unwrap();
            if attempt + 1 == crate::cloud::MAX_PENDING {
                server.drop_replies = 1;
            } else {
                server.fail_uploads = 1;
            }
        }
        let bind = if attempt == 0 {
            Bind::Enable
        } else {
            Bind::Existing
        };
        assert!(engine::sync(&a, None, bind).await.is_err());
    }
    assert_eq!(pending(&a), crate::cloud::MAX_PENDING);
    assert_eq!(remote.lock().unwrap().version, 1, "the last one committed");
    let created = installed(&remote);
    rotate(&a);
    requests(&remote);
    engine::sync(&a, None, Bind::Existing).await.unwrap();
    assert_eq!(
        requests(&remote),
        ["GET".to_owned(), format!("PUT if-match {}", tag(1))]
    );
    assert_ne!(installed(&remote), created);
    assert_eq!(installed(&remote), Some(own_write_key(&a)));
    assert_eq!(cloud_block(&remote), block(&a));
    assert_eq!(pending(&a), 0);
}

/// The cloud vault a device synchronized with disappears (a server that lost
/// the vault's head answers 404). Unchanged or edited, the device creates
/// nothing in the cloud, keeps its vault file and checkpoint as they are and
/// is stuck on the missing copy. A different vault uploaded later under the
/// same ID is never applied or overwritten.
#[tokio::test(flavor = "multi_thread")]
async fn a_vanished_cloud_vault_keeps_the_local_copy_and_binds_to_nothing_else() {
    let (_dir, a, remote) = connected(3).await;
    let checkpoint = crate::cloud::binding(&path(&a)).unwrap();
    let foreign = encrypt(&data(&a), &crate::encryption::synthetic_session(7, true));
    for edited in [false, true] {
        if edited {
            rename(&a, 2, "Edited offline");
        }
        let local = (data(&a), std::fs::read(path(&a)).unwrap());
        *remote.lock().unwrap() = Remote::default();
        let error = engine::sync_checked(&a, None, Bind::Existing)
            .await
            .unwrap_err();
        assert!(
            error.message.contains("Cloud vault is missing"),
            "{}",
            error.message
        );
        assert_eq!(error.stuck.map(|stuck| stuck.remote), Some(None));
        let sent = requests(&remote);
        assert!(
            !sent.iter().any(|r| r.contains("if-none-match *")),
            "{sent:?}"
        );
        assert_eq!(remote.lock().unwrap().version, 0, "created in the cloud");

        // Another vault now holds the ID: it is neither applied nor replaced.
        let version = publish(&remote, foreign.clone());
        assert!(
            engine::sync_checked(&a, None, Bind::Existing)
                .await
                .is_err()
        );
        requests(&remote);
        assert_eq!(remote.lock().unwrap().head(), Some(version));
        assert_eq!((data(&a), std::fs::read(path(&a)).unwrap()), local);
        assert_eq!(crate::cloud::binding(&path(&a)).unwrap(), checkpoint);
    }
}
